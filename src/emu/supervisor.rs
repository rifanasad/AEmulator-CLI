//! The bounded E7 supervisor that replaces the guest init with a service table and an action subset.
//!
//! It parses the `service`, `on <trigger> [&& <trigger>]*`, and top-level `import` subset of `init.rc`, plans the
//! services selected by an action (`start`, `class_start`, and `enable`) in file order with `setprop`, deferred
//! `trigger`, and `property:<name>=<value>` conditions in textual order, where a value of `*` matches any stored
//! value, runs each service as its own guest program with its own host, and reports each one's exit and stdout. It
//! never claims a boot; a missing program, an unsupported directive or command, an import outside the literal-path
//! subset, an invalid or special init.rc `setprop` name, a malformed wildcard property trigger, a trigger outside
//! the bound, or a failing service fails closed instead of continuing.

use crate::binder::BinderBroker;
use crate::emu::device::{FrameBuffer, PropertyStore};
use crate::emu::linux::{self, LinuxState, MemoryHost};
use crate::emu::machine::Machine;
use crate::error::{bail, Error, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Bounded supervisor limits that stand in for the kernel's service table.
pub const MAX_SERVICES: usize = 16;
pub const MAX_SERVICE_NAME: usize = 64;
pub const MAX_SERVICE_ARGUMENTS: usize = 8;
pub const MAX_SERVICE_CLASSES: usize = 8;
pub const MAX_SERVICE_TOKEN: usize = 256;
pub const MAX_OPTION_LINES: usize = 64;
pub const MAX_ACTIONS: usize = 16;
pub const MAX_ACTION_COMMANDS: usize = 32;
pub const MAX_ACTION_TRIGGERS: usize = 8;
pub const MAX_IMPORT_FILES: usize = 16;
pub const MAX_IMPORT_DEPTH: usize = 8;
pub const MAX_IMPORT_PATH: usize = 256;
pub const MAX_TRIGGER_EVENTS: usize = 64;

/// One `service` line of the init.rc subset: `service <name> <command> [argument...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    name: String,
    command: String,
    arguments: Vec<String>,
    class_names: Vec<String>,
    disabled: bool,
    oneshot: bool,
}

impl ServiceSpec {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn command(&self) -> &str {
        &self.command
    }

    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    /// The argv this service starts with: the command followed by its arguments.
    pub fn argv(&self) -> Vec<String> {
        let mut argv = vec![self.command.clone()];
        argv.extend(self.arguments.iter().cloned());
        argv
    }

    /// The service's class names. A service with no `class` option belongs to the `default` class, as Android
    /// init documents, and a `class` option replaces any earlier names with its deduplicated sorted set.
    pub fn class_names(&self) -> &[String] {
        &self.class_names
    }

    /// True when the service belongs to `class_name`.
    pub fn has_class(&self, class_name: &str) -> bool {
        self.class_names.iter().any(|name| name == class_name)
    }

    /// True when the service carries the `disabled` option, which keeps `class_start` from starting it directly and
    /// records a pending start instead.
    pub const fn disabled(&self) -> bool {
        self.disabled
    }

    /// True when the service carries the `oneshot` option; this supervisor never restarts a service anyway.
    pub const fn oneshot(&self) -> bool {
        self.oneshot
    }
}

/// One command inside an `on` action block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `start <service>`: plan that service unless it is already planned.
    Start(String),
    /// `class_start <class>`: plan every non-disabled service of that class in declaration order, and record a
    /// pending start for each disabled one, mirroring init's `SVC_DISABLED_START`.
    ClassStart(String),
    /// `enable <service>`: clear the service's `disabled` flag for the rest of the run; a pending start recorded by an
    /// earlier `class_start` fires now, while without one a later `class_start` may plan the service.
    Enable(String),
    /// `setprop <name> <value>`: apply one bounded property to the supervisor's property store.
    SetProp { name: String, value: String },
    /// `trigger <trigger>`: queue another bare trigger to run after the current event finishes.
    Trigger(String),
}

/// How one `property:` condition matches a value: an exact string or a single `*` wildcard that matches any value
/// of a set property.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PropertyValue {
    Exact(String),
    Wildcard,
}

/// One `property:<name>=<value>` condition in an action trigger. A value is an exact bounded property value or the
/// single `*` wildcard; empty values and wildcards anywhere else are outside this bounded subset.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PropertyTrigger {
    name: String,
    value: PropertyValue,
}

impl PropertyTrigger {
    /// True when this condition accepts `value`. A wildcard accepts any value, mirroring init's wildcard property
    /// trigger; an exact condition compares literally.
    fn matches(&self, value: &str) -> bool {
        match &self.value {
            PropertyValue::Exact(expected) => expected == value,
            PropertyValue::Wildcard => true,
        }
    }

    /// True when the live store satisfies this condition by itself. Every stored value is non-empty, so a wildcard
    /// matches exactly the properties that are set, mirroring init's check that reads the property and rejects an
    /// empty result.
    fn matches_store(&self, properties: &PropertyStore) -> bool {
        match &self.value {
            PropertyValue::Exact(expected) => properties.get(&self.name) == Some(expected.as_str()),
            PropertyValue::Wildcard => properties.get(&self.name).is_some(),
        }
    }

    /// The condition's value text: the exact value or `*` for a wildcard.
    fn value_text(&self) -> &str {
        match &self.value {
            PropertyValue::Exact(value) => value.as_str(),
            PropertyValue::Wildcard => "*",
        }
    }
}

/// One `on <trigger> [&& <trigger>]*` action block: at most one bare event trigger, `property:` conditions, and its
/// commands in file order. A trigger token is a bare event name or `property:<name>=<value>`, where `*` as the whole
/// value matches any stored value, and the `&&` token joins them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    trigger: String,
    event: Option<String>,
    properties: Vec<PropertyTrigger>,
    commands: Vec<Command>,
}

impl Action {
    /// The trigger text as written in init.rc with its tokens joined by single spaces: a bare name, one property
    /// trigger, or a `&&`-joined compound.
    pub fn trigger(&self) -> &str {
        &self.trigger
    }

    /// The bare event trigger, or `None` for a property-only action. An action has at most one event trigger.
    pub fn event_trigger(&self) -> Option<&str> {
        self.event.as_deref()
    }

    /// The `(name, value)` property conditions in file order, with `*` for a wildcard.
    pub fn property_triggers(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.properties.iter().map(|trigger| (trigger.name.as_str(), trigger.value_text()))
    }

    pub fn commands(&self) -> &[Command] {
        &self.commands
    }

    fn has_event(&self, name: &str) -> bool {
        self.event.as_deref() == Some(name)
    }

    /// Checks every property condition against `properties`. When `changed` names the property change being
    /// evaluated, that condition is compared with the change's own value, mirroring init's
    /// `Action::CheckPropertyTriggers`, so the queued event carries the value it saw; otherwise a condition is
    /// checked against the live store, where a wildcard requires the property to be set because stored values are
    /// non-empty.
    fn properties_match(&self, properties: &PropertyStore, changed: Option<(&str, &str)>) -> bool {
        self.properties.iter().all(|trigger| {
            if let Some((_, value)) = changed.filter(|(name, _)| *name == trigger.name.as_str()) {
                return trigger.matches(value);
            }
            trigger.matches_store(properties)
        })
    }

    /// Mirrors `Action::CheckEvent`: an event trigger matches only bare events and requires every property
    /// condition to hold in the current store; a property change matches only property-only actions, must name one
    /// of the action's own property conditions (exact or wildcard) with the event's value, and checks every other
    /// condition against the current store.
    fn matches_event(&self, event: &Event, properties: &PropertyStore) -> bool {
        match event {
            Event::Bare(name) => self.has_event(name) && self.properties_match(properties, None),
            Event::Property { name, value } => {
                self.event.is_none()
                    && self
                        .properties
                        .iter()
                        .any(|trigger| trigger.name == *name && trigger.matches(value))
                    && self.properties_match(properties, Some((name.as_str(), value.as_str())))
            }
        }
    }

    /// True when a `setprop` change with this name and value could make this property-only action match: the
    /// change must satisfy one of its property conditions so `CheckEvent` can be evaluated against the event.
    fn watches_property(&self, name: &str, value: &str) -> bool {
        self.event.is_none() && self.properties.iter().any(|trigger| trigger.name == name && trigger.matches(value))
    }
}

/// One queued event: a bare trigger name or a property change `(name, value)` that has not been checked yet.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Bare(String),
    Property { name: String, value: String },
}

/// One queued execution step of the event whose actions are being applied.
enum Step {
    SetProp(String, String),
    Start(usize),
    Trigger(String),
}

/// Which block the following indented lines belong to.
#[derive(Debug, Clone, Copy)]
enum Section {
    Service(usize),
    Action(usize),
}

/// The parsed supervisor: services in file order, actions in file order, and the inert option lines it counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Supervisor {
    services: Vec<ServiceSpec>,
    actions: Vec<Action>,
    ignored_option_lines: usize,
}

/// One started service: its name, the exit code its program returned, the steps it consumed, and what it wrote to
/// stdout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceReport {
    name: String,
    exit: i32,
    steps: u64,
    stdout: Vec<u8>,
}

impl ServiceReport {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn exit(&self) -> i32 {
        self.exit
    }

    pub const fn steps(&self) -> u64 {
        self.steps
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }
}

/// The whole run: one report per service, in the order they were started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    started: Vec<ServiceReport>,
}

impl Report {
    pub fn started(&self) -> &[ServiceReport] {
        &self.started
    }

    /// True when every service exited zero, which is the only honest reading of "the chain ran".
    pub fn all_succeeded(&self) -> bool {
        !self.started.is_empty() && self.started.iter().all(|report| report.exit == 0)
    }
}

/// One import loader for [`Supervisor::parse_loaded`]: resolves one validated import path to its text.
type ImportLoader<'a> = &'a mut dyn FnMut(&str) -> Result<String>;

/// One parse in progress: tables shared by the root file and every import, with the optional file map or loader and
/// the set of files already parsed so a repeated or cyclic import fails closed.
struct ParseSession<'a> {
    services: Vec<ServiceSpec>,
    actions: Vec<Action>,
    ignored_option_lines: usize,
    files: Option<&'a BTreeMap<String, String>>,
    loader: Option<ImportLoader<'a>>,
    visited: BTreeSet<String>,
}

/// An import path must be an absolute, literal, normalized ASCII path: property expansion, wildcards, relative
/// paths, `.`/`..` segments, trailing slashes, and over-long paths are outside this bounded subset.
fn validate_import_path(path: &str) -> Result<()> {
    if path.len() > MAX_IMPORT_PATH {
        return bail(format!("import path exceeds {MAX_IMPORT_PATH} bytes"));
    }
    if !path.starts_with('/') {
        return bail(format!("import path `{path}` must be absolute"));
    }
    if !path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
    {
        return bail(format!("import path `{path}` contains characters outside the literal-path subset"));
    }
    if path
        .split('/')
        .skip(1)
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return bail(format!(
            "import path `{path}` must be normalized without empty, `.` or `..` segments"
        ));
    }
    Ok(())
}

/// A bare trigger name is a short ASCII word shared by `on <trigger>` lines and `trigger <name>` commands.
fn validate_trigger_name(name: &str) -> Result<()> {
    if name.len() > MAX_SERVICE_TOKEN
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return bail(format!("trigger `{name}` is outside the supported bare-trigger subset"));
    }
    Ok(())
}

/// Refuses an init.rc `setprop` name whose AOSP meaning this bounded supervisor does not model. Android init's
/// `do_setprop` rejects every `ctl.*` name and `selinux.restorecon_recursive`; power control, persistent properties,
/// and next-boot properties also have semantics this surface cannot carry, so all of them fail closed at parse time
/// instead of being stored as ordinary values.
fn validate_setprop_name(name: &str) -> Result<()> {
    if name.starts_with("ctl.") {
        return bail(format!(
            "init.rc setprop `{name}` cannot set ctl. properties from init; call start, class_start, or enable directly"
        ));
    }
    if name == "selinux.restorecon_recursive" {
        return bail("init.rc setprop `selinux.restorecon_recursive` cannot restore labels; restorecon is outside the supported subset");
    }
    if name == "sys.powerctl" {
        return bail("init.rc setprop `sys.powerctl` is outside the supported subset; power control is not modeled");
    }
    if name.starts_with("persist.") || name.starts_with("next_boot.") {
        return bail(format!(
            "init.rc setprop `{name}` is outside the supported subset; persistent and next-boot properties are not modeled"
        ));
    }
    Ok(())
}

/// Parses the trigger tokens of an `on` line: `<trigger> [&& <trigger>]*` where a trigger is a bare event name or
/// a `property:<name>=<value>` condition. An exact value is checked with the property store's own name and value
/// rules; a value that is exactly `*` is the wildcard matching any stored value, and `*` anywhere else is refused.
/// At most one event trigger and `MAX_ACTION_TRIGGERS` triggers are accepted, a repeated property name fails
/// closed, and an empty value fails closed. Returns the display text, the event trigger, and the property
/// conditions.
fn parse_action_triggers(tokens: &[&str]) -> Result<(String, Option<String>, Vec<PropertyTrigger>)> {
    if tokens.is_empty() {
        return bail("an on line needs a trigger");
    }
    let mut event: Option<String> = None;
    let mut properties: Vec<PropertyTrigger> = Vec::new();
    for (index, token) in tokens.iter().copied().enumerate() {
        if index % 2 == 1 {
            if token != "&&" {
                return bail("`&&` is the only symbol allowed to join action triggers");
            }
            continue;
        }
        if index / 2 >= MAX_ACTION_TRIGGERS {
            return bail(format!("an action has more than {MAX_ACTION_TRIGGERS} triggers"));
        }
        if let Some(spec) = token.strip_prefix("property:") {
            if token.len() > MAX_SERVICE_TOKEN {
                return bail(format!("trigger `{token}` exceeds {MAX_SERVICE_TOKEN} bytes"));
            }
            let (name, value) = spec
                .split_once('=')
                .ok_or_else(|| Error::new(format!("property trigger `{token}` needs a name=value pair")))?;
            let value = if value == "*" {
                PropertyStore::check_name(name).map_err(|error| Error::new(format!("property trigger `{token}`: {error}")))?;
                PropertyValue::Wildcard
            } else {
                if spec.contains('*') {
                    return bail(format!("property trigger `{token}` may only use `*` as the whole value"));
                }
                PropertyStore::new()
                    .set(name, value)
                    .map_err(|error| Error::new(format!("property trigger `{token}`: {error}")))?;
                PropertyValue::Exact(value.to_string())
            };
            if properties.iter().any(|trigger| trigger.name == name) {
                return bail(format!("multiple property triggers for `{name}` are outside the supported subset"));
            }
            properties.push(PropertyTrigger {
                name: name.to_string(),
                value,
            });
        } else {
            validate_trigger_name(token)?;
            if event.is_some() {
                return bail("an action may have only one event trigger");
            }
            event = Some(token.to_string());
        }
    }
    if tokens.len() % 2 == 0 {
        return bail("an action trigger list cannot end with `&&`");
    }
    Ok((tokens.join(" "), event, properties))
}

/// Queues one deferred event, refusing the push once the pending queue reaches the same bound as the processed-event
/// budget so a trigger or property cycle cannot grow without limit.
fn enqueue_event(queue: &mut VecDeque<Event>, event: Event) -> Result<()> {
    if queue.len() >= MAX_TRIGGER_EVENTS {
        return bail(format!("init.rc trigger queue holds more than {MAX_TRIGGER_EVENTS} pending events"));
    }
    queue.push_back(event);
    Ok(())
}

/// Applies one bounded `ctl.start` control message: its value names a declared service, which is scheduled at most
/// once per run by appending a start step; an unknown service fails closed. A service already planned is a no-op.
fn schedule_control_start(services: &[ServiceSpec], value: &str, scheduled: &mut [bool], steps: &mut VecDeque<Step>) -> Result<()> {
    let index = services
        .iter()
        .position(|service| service.name == value)
        .ok_or_else(|| Error::new(format!("ctl.start names unknown service `{value}`")))?;
    if !scheduled[index] {
        scheduled[index] = true;
        steps.push_back(Step::Start(index));
    }
    Ok(())
}

impl<'a> ParseSession<'a> {
    fn parse_source(&mut self, text: &str, label: &str, depth: usize) -> Result<()> {
        let mut section: Option<Section> = None;
        for line in text.lines() {
            let trimmed = line.trim_end();
            let trimmed = trimmed.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                let mut tokens = trimmed.split_whitespace();
                let keyword = tokens.next().unwrap_or_default();
                match section {
                    Some(Section::Service(index)) => {
                        let service = &mut self.services[index];
                        if keyword == "class" {
                            let mut class_names = Vec::new();
                            for class_name in tokens {
                                if class_names.len() >= MAX_SERVICE_CLASSES {
                                    return bail(format!("a class option names more than {MAX_SERVICE_CLASSES} classes"));
                                }
                                if class_name.len() > MAX_SERVICE_NAME {
                                    return bail(format!("class name `{class_name}` exceeds {MAX_SERVICE_NAME} bytes"));
                                }
                                class_names.push(class_name.to_string());
                            }
                            if class_names.is_empty() {
                                return bail("a class option needs at least one class name");
                            }
                            class_names.sort();
                            class_names.dedup();
                            service.class_names = class_names;
                        } else if keyword == "disabled" {
                            if tokens.next().is_some() {
                                return bail("the disabled option takes no argument");
                            }
                            service.disabled = true;
                        } else if keyword == "oneshot" {
                            if tokens.next().is_some() {
                                return bail("the oneshot option takes no argument");
                            }
                            service.oneshot = true;
                        } else if matches!(keyword, "start" | "class_start" | "enable" | "setprop" | "trigger") {
                            return bail(format!("init.rc action command `{keyword}` cannot appear in a service block"));
                        } else if keyword == "import" {
                            return bail("init.rc import is only supported as a top-level line");
                        } else {
                            self.ignored_option_lines += 1;
                            if self.ignored_option_lines > MAX_OPTION_LINES {
                                return bail(format!("init.rc has more than {MAX_OPTION_LINES} ignored option lines"));
                            }
                        }
                    }
                    Some(Section::Action(index)) => {
                        let action = &mut self.actions[index];
                        if action.commands.len() >= MAX_ACTION_COMMANDS {
                            return bail(format!("init.rc action has more than {MAX_ACTION_COMMANDS} commands"));
                        }
                        let command = match keyword {
                            "start" | "class_start" | "enable" => {
                                let target = tokens.next().ok_or_else(|| Error::new("an action command needs a target"))?;
                                if tokens.next().is_some() {
                                    return bail(format!("action command `{keyword}` takes exactly one target"));
                                }
                                if target.len() > MAX_SERVICE_NAME {
                                    return bail(format!("action target `{target}` exceeds {MAX_SERVICE_NAME} bytes"));
                                }
                                match keyword {
                                    "start" => Command::Start(target.to_string()),
                                    "class_start" => Command::ClassStart(target.to_string()),
                                    _ => Command::Enable(target.to_string()),
                                }
                            }
                            "setprop" => {
                                let name = tokens.next().ok_or_else(|| Error::new("a setprop command needs a name"))?;
                                let value = tokens.next().ok_or_else(|| Error::new("a setprop command needs a value"))?;
                                if tokens.next().is_some() {
                                    return bail("a setprop command takes exactly one name and one value");
                                }
                                PropertyStore::new()
                                    .set(name, value)
                                    .map_err(|error| Error::new(format!("setprop `{name}`: {error}")))?;
                                validate_setprop_name(name)?;
                                Command::SetProp {
                                    name: name.to_string(),
                                    value: value.to_string(),
                                }
                            }
                            "trigger" => {
                                let name = tokens.next().ok_or_else(|| Error::new("a trigger command needs a name"))?;
                                if tokens.next().is_some() {
                                    return bail("a trigger command takes exactly one name");
                                }
                                validate_trigger_name(name)?;
                                Command::Trigger(name.to_string())
                            }
                            _ => return bail(format!("init.rc action command `{keyword}` is outside the supported subset")),
                        };
                        action.commands.push(command);
                    }
                    None => return bail("init.rc indented line appears before a service or on block"),
                }
                continue;
            }
            let mut tokens = trimmed.split_whitespace();
            let directive = tokens.next().unwrap_or_default();
            match directive {
                "service" => {
                    if self.services.len() >= MAX_SERVICES {
                        return bail(format!("init.rc has more than {MAX_SERVICES} services"));
                    }
                    let name = tokens.next().ok_or_else(|| Error::new("a service line needs a name"))?;
                    if name.len() > MAX_SERVICE_NAME {
                        return bail(format!("service name `{name}` exceeds {MAX_SERVICE_NAME} bytes"));
                    }
                    if self.services.iter().any(|service: &ServiceSpec| service.name == name) {
                        return bail(format!("init.rc repeats the service name `{name}`"));
                    }
                    let command = tokens.next().ok_or_else(|| Error::new("a service line needs a command"))?;
                    if command.len() > MAX_SERVICE_TOKEN {
                        return bail(format!("service command exceeds {MAX_SERVICE_TOKEN} bytes"));
                    }
                    let mut arguments = Vec::new();
                    for argument in tokens {
                        if arguments.len() >= MAX_SERVICE_ARGUMENTS {
                            return bail(format!("service `{name}` has more than {MAX_SERVICE_ARGUMENTS} arguments"));
                        }
                        if argument.len() > MAX_SERVICE_TOKEN {
                            return bail(format!("argument of service `{name}` exceeds {MAX_SERVICE_TOKEN} bytes"));
                        }
                        arguments.push(argument.to_string());
                    }
                    self.services.push(ServiceSpec {
                        name: name.to_string(),
                        command: command.to_string(),
                        arguments,
                        class_names: vec!["default".to_string()],
                        disabled: false,
                        oneshot: false,
                    });
                    section = Some(Section::Service(self.services.len() - 1));
                }
                "on" => {
                    let mut trigger_tokens: Vec<&str> = Vec::new();
                    for token in tokens {
                        if trigger_tokens.len() >= MAX_ACTION_TRIGGERS * 2 {
                            return bail(format!("an on line has more than {MAX_ACTION_TRIGGERS} triggers"));
                        }
                        trigger_tokens.push(token);
                    }
                    let (trigger, event, properties) = parse_action_triggers(&trigger_tokens)?;
                    if self.actions.len() >= MAX_ACTIONS {
                        return bail(format!("init.rc has more than {MAX_ACTIONS} actions"));
                    }
                    self.actions.push(Action {
                        trigger,
                        event,
                        properties,
                        commands: Vec::new(),
                    });
                    section = Some(Section::Action(self.actions.len() - 1));
                }
                "import" => {
                    let target = tokens.next().ok_or_else(|| Error::new("an import line needs a path"))?;
                    if tokens.next().is_some() {
                        return bail("an import line takes exactly one path");
                    }
                    if self.files.is_none() && self.loader.is_none() {
                        return bail(format!("{label}: import `{target}` needs a file map; use parse_files"));
                    }
                    validate_import_path(target)?;
                    if depth >= MAX_IMPORT_DEPTH {
                        return bail(format!("init.rc import depth exceeds {MAX_IMPORT_DEPTH} at `{target}`"));
                    }
                    if self.visited.len() >= MAX_IMPORT_FILES {
                        return bail(format!("init.rc parses more than {MAX_IMPORT_FILES} files"));
                    }
                    if self.visited.contains(target) {
                        return bail(format!("import `{target}` repeats or cycles an already parsed file"));
                    }
                    let contents: String = if let Some(files) = self.files {
                        files
                            .get(target)
                            .cloned()
                            .ok_or_else(|| Error::new(format!("imported init.rc `{target}` is not in the file map")))?
                    } else {
                        let loader = self.loader.as_mut().ok_or_else(|| Error::new("import loader is missing"))?;
                        loader(target).map_err(|error| Error::new(format!("imported init.rc `{target}`: {error}")))?
                    };
                    self.visited.insert(target.to_string());
                    self.parse_source(&contents, target, depth + 1)
                        .map_err(|error| Error::new(format!("import `{target}`: {error}")))?;
                    section = None;
                }
                _ => return bail(format!("init.rc directive `{directive}` is outside the supported subset")),
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        for action in &self.actions {
            for command in &action.commands {
                match command {
                    Command::Start(name) => {
                        if !self.services.iter().any(|service| service.name == name.as_str()) {
                            return bail(format!("action `{}` starts unknown service `{name}`", action.trigger));
                        }
                    }
                    Command::ClassStart(class_name) => {
                        if !self.services.iter().any(|service| service.has_class(class_name.as_str())) {
                            return bail(format!("action `{}` starts unknown class `{class_name}`", action.trigger));
                        }
                    }
                    Command::Enable(name) => {
                        if !self.services.iter().any(|service| service.name == name.as_str()) {
                            return bail(format!("action `{}` enables unknown service `{name}`", action.trigger));
                        }
                    }
                    Command::SetProp { .. } => {}
                    Command::Trigger(name) => {
                        if !self.actions.iter().any(|action| action.has_event(name)) {
                            return bail(format!("action `{}` triggers unknown trigger `{name}`", action.trigger));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn finish(self) -> Supervisor {
        Supervisor {
            services: self.services,
            actions: self.actions,
            ignored_option_lines: self.ignored_option_lines,
        }
    }
}

impl Supervisor {
    /// Parses the init.rc subset: `service` lines with their indented options (`class`, `disabled`, `oneshot`, and
    /// inert option lines that are counted), `on <trigger> [&& <trigger>]*` lines (at most one event trigger and
    /// `property:<name>=<value>` conditions, where `*` is a whole-value wildcard) with indented
    /// `start`/`class_start`/`enable`/`setprop`/`trigger` commands, comments, and blank lines. Top-level `import`
    /// lines need a file map, so this entry point rejects them. A `class` option takes one or more class names,
    /// replaces any earlier class list for that service, and is deduplicated into sorted order; a service with no
    /// class option belongs to `default`. Property names and exact values are validated with the same bounded rules
    /// as the guest property store, empty values and wildcards in any other position are refused, a `setprop` of a
    /// special name whose AOSP meaning this store cannot model (`ctl.*`, `selinux.restorecon_recursive`,
    /// `sys.powerctl`, `persist.*`, or `next_boot.*`) fails closed, repeated event triggers or property names fail
    /// closed, and an event `trigger` command must name an event trigger that has an `on` action somewhere in the
    /// merged file set. Unknown directives, unknown action commands, repeated service names, over-long tables, and
    /// references to unknown services or classes all fail closed.
    pub fn parse(text: &str) -> Result<Self> {
        let mut session = ParseSession {
            services: Vec::new(),
            actions: Vec::new(),
            ignored_option_lines: 0,
            files: None,
            loader: None,
            visited: BTreeSet::new(),
        };
        session.parse_source(text, "<init.rc>", 0)?;
        session.validate()?;
        Ok(session.finish())
    }

    /// Parses `root` and every top-level `import` reachable from it out of `files`, depth-first at the import line,
    /// so imported services and actions keep their file order. Import paths must be absolute, literal, normalized,
    /// and within the path, depth, and file-count bounds; a missing file, repeated or cyclic import, duplicate
    /// service across files, or reference to an unknown service or class fails closed.
    pub fn parse_files(files: &BTreeMap<String, String>, root: &str) -> Result<Self> {
        validate_import_path(root)?;
        let text = files
            .get(root)
            .ok_or_else(|| Error::new(format!("init.rc root `{root}` is not in the file map")))?;
        let mut visited = BTreeSet::new();
        visited.insert(root.to_string());
        let mut session = ParseSession {
            services: Vec::new(),
            actions: Vec::new(),
            ignored_option_lines: 0,
            files: Some(files),
            loader: None,
            visited,
        };
        session.parse_source(text, root, 0)?;
        session.validate()?;
        Ok(session.finish())
    }

    /// Parses `root`'s `text` and every top-level `import` reachable from it, calling `load` for each imported
    /// path depth-first at the import line so imported services and actions keep their file order. The loader sees
    /// only absolute, literal, normalized import paths after the file-count and cycle bounds pass, and its error or
    /// text fails closed; the root itself is never fetched by the loader. Import bounds and validation match
    /// [`Self::parse_files`].
    pub fn parse_loaded<F>(root: &str, text: &str, mut load: F) -> Result<Self>
    where
        F: FnMut(&str) -> Result<String>,
    {
        validate_import_path(root)?;
        let mut visited = BTreeSet::new();
        visited.insert(root.to_string());
        let mut session = ParseSession {
            services: Vec::new(),
            actions: Vec::new(),
            ignored_option_lines: 0,
            files: None,
            loader: Some(&mut load),
            visited,
        };
        session.parse_source(text, root, 0)?;
        session.validate()?;
        Ok(session.finish())
    }

    pub fn services(&self) -> &[ServiceSpec] {
        &self.services
    }

    pub fn actions(&self) -> &[Action] {
        &self.actions
    }

    pub const fn ignored_option_lines(&self) -> usize {
        self.ignored_option_lines
    }

    /// Starts the services selected by the `on boot` action, each as its own guest program with its own host, and
    /// reports the result. A fresh binder broker is shared across the run, so a service that registers a name is
    /// visible to services started after it, and a fresh property store carries `setprop` commands between services
    /// for this call only. A missing action, a missing program, an invalid property, or a failing guest fails closed.
    pub fn run(&self, programs: &BTreeMap<String, Vec<u8>>, max_steps: u64) -> Result<Report> {
        let mut binder = BinderBroker::new();
        self.run_with_binder(programs, max_steps, &mut binder)
    }

    /// Starts the services selected by the `on boot` action against a caller-owned binder broker, so registrations,
    /// links, and transactions survive from one service to the next and remain observable after the run returns.
    /// Properties set by `setprop` are still fresh for this call.
    pub fn run_with_binder(&self, programs: &BTreeMap<String, Vec<u8>>, max_steps: u64, binder: &mut BinderBroker) -> Result<Report> {
        self.run_trigger("boot", programs, max_steps, binder)
    }

    /// Runs every `on <trigger>` action matching `trigger` with a fresh property store for this call, so `setprop`
    /// commands are visible to services started by the same call but do not survive to another one.
    pub fn run_trigger(
        &self,
        trigger: &str,
        programs: &BTreeMap<String, Vec<u8>>,
        max_steps: u64,
        binder: &mut BinderBroker,
    ) -> Result<Report> {
        let mut properties = PropertyStore::new();
        self.run_trigger_with_properties(trigger, programs, max_steps, binder, &mut properties)
    }

    /// Runs every action matching the initial bare `trigger`, every action reached through `trigger` commands, and
    /// every property-only action reached by a `setprop` change, all sharing the caller's property store and binder
    /// broker. An event-triggered action runs when its event is processed only if all of its property conditions
    /// hold at that moment, so a property turning true later does not revive a past event. A property-only action
    /// runs when a queued change matches one of its `property:<name>=<value>` conditions and every other condition
    /// holds when the change is processed; a value of `*` matches any value of a set property, and an unset property
    /// satisfies no condition. The initial trigger is processed first; a `trigger` command or
    /// a matching `setprop` queues its event behind the current event, so all commands of the current event finish
    /// first. At most `MAX_TRIGGER_EVENTS` events are processed and at most that many may wait in the queue. A
    /// `setprop` updates the store immediately and queues a property event even when the value is unchanged; initial
    /// properties already in the caller's store do not queue anything by themselves. Each service starts with a copy
    /// of the store as it stands at its `start`, and a guest reads the snapshot through `/dev/__properties__` or one
    /// named value through `PROP_GET` on the bounded property-service node, while a set through that node is validated
    /// at request time and applied to the caller's store after the service exits. A `ctl.start` set from the guest
    /// property node is not stored: its value names a service to start and an unknown service fails closed; an init.rc
    /// `setprop ctl.*` command is rejected at parse time, as init's own `setprop` rejects it. A `class_start` plans
    /// the non-disabled services of its class and records a pending start for each `disabled` one, mirroring init's
    /// `SVC_DISABLED_START`; an `enable` clears the disabled flag and starts a service that holds such a pending
    /// start, while without one it only marks the service enabled for a later `class_start`. An explicit `start` may
    /// launch a disabled service at any time and clears its disabled state. Planning the same service twice across
    /// the whole run is a no-op. Each service gets its own address space, host, and
    /// descriptor table; the caller's binder broker, property store, and framebuffer are carried between them, so a
    /// framebuffer draw by one service is visible to the next and to the caller after the run.
    pub fn run_trigger_with_framebuffer(
        &self,
        trigger: &str,
        programs: &BTreeMap<String, Vec<u8>>,
        max_steps: u64,
        binder: &mut BinderBroker,
        properties: &mut PropertyStore,
        framebuffer: &mut FrameBuffer,
    ) -> Result<Report> {
        if !self.actions.iter().any(|action| action.has_event(trigger)) {
            return bail(format!("init.rc has no `on {trigger}` action"));
        }
        let mut queue: VecDeque<Event> = VecDeque::new();
        queue.push_back(Event::Bare(trigger.to_string()));
        let mut processed_events = 0usize;
        let mut scheduled = vec![false; self.services.len()];
        let mut disabled: Vec<bool> = self.services.iter().map(|service| service.disabled).collect();
        let mut pending_start = vec![false; self.services.len()];
        let mut started = Vec::new();
        while let Some(event) = queue.pop_front() {
            processed_events += 1;
            if processed_events > MAX_TRIGGER_EVENTS {
                return bail(format!("init.rc trigger queue processed more than {MAX_TRIGGER_EVENTS} events"));
            }
            let event_label = match &event {
                Event::Bare(name) => name.clone(),
                Event::Property { name, value } => format!("property:{name}={value}"),
            };
            let mut steps: VecDeque<Step> = VecDeque::new();
            let store: &PropertyStore = properties;
            for action in self.actions.iter().filter(|action| action.matches_event(&event, store)) {
                for command in &action.commands {
                    match command {
                        Command::Start(name) => {
                            let index = self
                                .services
                                .iter()
                                .position(|service| service.name == name.as_str())
                                .ok_or_else(|| Error::new(format!("unknown service `{name}`")))?;
                            // init's `Start` resets the disabled and pending-start flags before planning.
                            disabled[index] = false;
                            pending_start[index] = false;
                            if !scheduled[index] {
                                scheduled[index] = true;
                                steps.push_back(Step::Start(index));
                            }
                        }
                        Command::ClassStart(class_name) => {
                            for (index, service) in self.services.iter().enumerate() {
                                if !service.has_class(class_name.as_str()) {
                                    continue;
                                }
                                if disabled[index] {
                                    // `StartIfNotDisabled` records `SVC_DISABLED_START` instead of starting.
                                    pending_start[index] = true;
                                } else {
                                    pending_start[index] = false;
                                    if !scheduled[index] {
                                        scheduled[index] = true;
                                        steps.push_back(Step::Start(index));
                                    }
                                }
                            }
                        }
                        Command::Enable(name) => {
                            let index = self
                                .services
                                .iter()
                                .position(|service| service.name == name.as_str())
                                .ok_or_else(|| Error::new(format!("unknown service `{name}`")))?;
                            disabled[index] = false;
                            // `Service::Enable` starts the service only when a skipped `class_start` left a pending
                            // start; otherwise the flag change waits for a later `class_start`.
                            if pending_start[index] {
                                pending_start[index] = false;
                                if !scheduled[index] {
                                    scheduled[index] = true;
                                    steps.push_back(Step::Start(index));
                                }
                            }
                        }
                        Command::SetProp { name, value } => steps.push_back(Step::SetProp(name.clone(), value.clone())),
                        Command::Trigger(name) => steps.push_back(Step::Trigger(name.clone())),
                    }
                }
            }
            while let Some(step) = steps.pop_front() {
                match step {
                    Step::SetProp(name, value) => {
                        // The parser rejects `ctl.*` at parse time, so an init.rc `setprop` always stores its value.
                        properties
                            .set(&name, &value)
                            .map_err(|error| Error::new(format!("action `{event_label}` setprop `{name}`: {error}")))?;
                        if self.actions.iter().any(|action| action.watches_property(&name, &value)) {
                            enqueue_event(&mut queue, Event::Property { name, value })?;
                        }
                    }
                    Step::Trigger(name) => enqueue_event(&mut queue, Event::Bare(name))?,
                    Step::Start(index) => {
                        let service = &self.services[index];
                        let bytes = programs
                            .get(service.name())
                            .ok_or_else(|| Error::new(format!("service `{}` has no program to start", service.name())))?;
                        let (mut machine, initial_brk) = Machine::from_elf_with_args(bytes, &service.argv())?;
                        machine.devices.binder = std::mem::take(binder);
                        machine.devices.properties = properties.clone();
                        // Move the caller's framebuffer into the guest and take it back before the exit check.
                        machine.devices.framebuffer = std::mem::take(framebuffer);
                        let mut host = MemoryHost::new();
                        let mut state = LinuxState::new(initial_brk);
                        let outcome = linux::run(&mut machine, &mut host, &mut state, max_steps);
                        *binder = std::mem::take(&mut machine.devices.binder);
                        *framebuffer = std::mem::take(&mut machine.devices.framebuffer);
                        let exit = outcome.map_err(|error| Error::new(format!("service `{}` failed: {error}", service.name())))?;
                        // Apply the property sets this guest requested through the property-service node. Draining
                        // here, before the next service clones the store, keeps a `ro.*` write-once decision at its
                        // request-time state and lets a guest set fire its `on property:` action in this same run.
                        for (name, value) in machine.devices.pending_property_sets.drain(..) {
                            if name == "ctl.start" {
                                schedule_control_start(&self.services, &value, &mut scheduled, &mut steps)
                                    .map_err(|error| Error::new(format!("service `{}` {error}", service.name())))?;
                            } else {
                                properties
                                    .set(&name, &value)
                                    .map_err(|error| Error::new(format!("service `{}` setprop `{name}`: {error}", service.name())))?;
                                if self.actions.iter().any(|action| action.watches_property(&name, &value)) {
                                    enqueue_event(&mut queue, Event::Property { name, value })?;
                                }
                            }
                        }
                        started.push(ServiceReport {
                            name: service.name().to_string(),
                            exit: exit.code,
                            steps: exit.steps,
                            stdout: host.stdout(),
                        });
                    }
                }
            }
        }
        Ok(Report { started })
    }

    /// Runs every action matching the initial bare `trigger` with a fresh property store and an internal framebuffer,
    /// delegating to [`Self::run_trigger_with_framebuffer`]; `setprop` commands do not survive to another call.
    pub fn run_trigger_with_properties(
        &self,
        trigger: &str,
        programs: &BTreeMap<String, Vec<u8>>,
        max_steps: u64,
        binder: &mut BinderBroker,
        properties: &mut PropertyStore,
    ) -> Result<Report> {
        let mut framebuffer = FrameBuffer::default();
        self.run_trigger_with_framebuffer(trigger, programs, max_steps, binder, properties, &mut framebuffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emu::device::PixelFormat;

    /// One fixed ET_EXEC skeleton: a single RWX PT_LOAD maps file bytes 0..0x3000 onto virtual 0x1000..0x4000, so a
    /// virtual address `V` lives at file offset `V - 0x1000` and the entry at virtual `0x2000` is file offset `0x1000`.
    fn service_elf_skeleton() -> Vec<u8> {
        let mut bytes = vec![0u8; 0x3000];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // AArch64
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x2000u64.to_le_bytes()); // entry, past the header inside the segment
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        bytes[68..72].copy_from_slice(&7u32.to_le_bytes()); // RWX
        bytes[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // p_vaddr
        bytes[88..96].copy_from_slice(&0x1000u64.to_le_bytes()); // p_paddr
        bytes[96..104].copy_from_slice(&0x3000u64.to_le_bytes()); // p_filesz
        bytes[104..112].copy_from_slice(&0x3000u64.to_le_bytes()); // p_memsz
        bytes[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        bytes
    }

    /// One hand-assembled guest program: it writes `text` to fd 1 and exits with `code`. The words are derived
    /// from the ARM ARM exactly as the E1/E2 fixtures are: MOVZ x0/x1/x2/x8, SVC #0, then MOVZ x0/x8 and SVC #0.
    fn service_elf(text: &[u8], code: u32) -> Vec<u8> {
        let mut bytes = service_elf_skeleton();
        let program: [u32; 8] = [
            0xD2800020,             // movz x0, #1                 ; fd 1
            0xD2860001,             // movz x1, #0x3000            ; buffer
            0xD2800082,             // movz x2, #4                 ; four bytes
            0xD2800808,             // movz x8, #64                ; write
            0xD4000001,             // svc  #0
            0xD2800000 | code << 5, // movz x0, #code
            0xD2800BA8,             // movz x8, #93                ; exit
            0xD4000001,             // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2000 + text.len()].copy_from_slice(text);
        bytes
    }

    /// One hand-assembled guest that opens `/dev/binder`, issues one `BINDER_REGISTER` or `BINDER_LOOKUP` request,
    /// and exits with the ioctl result as its exit code. The 48-byte call record sits at virtual `0x3000` (pid at +0,
    /// payload pointer at +24 = virtual `0x3040`, payload length at +32), the service name at `0x3040`, and the
    /// device path at `0x3080`. `movn x0, #99` is `AT_FDCWD` (-100), the MOVZ/MOVK pair builds `0xC030_4201` or
    /// `0xC030_4202` from the two 16-bit halves, and SVC #0 traps. Both constants are checked against the adapter
    /// encodings in `tests/device_syscalls.rs`.
    fn binder_service_elf(pid: u32, name: &str, register: bool) -> Vec<u8> {
        assert!(name.len() <= crate::binder::MAX_BINDER_NAME_BYTES);
        let mut bytes = service_elf_skeleton();
        let low: u32 = if register { 0x4201 } else { 0x4202 };
        let program: [u32; 12] = [
            0x92800C60,                // movn x0, #99               ; AT_FDCWD (-100)
            0xD2861001,                // movz x1, #0x3080           ; "/dev/binder"
            0xD2800042,                // movz x2, #2                ; O_RDWR
            0xD2800708,                // movz x8, #56               ; openat
            0xD4000001,                // svc  #0
            0xD2B80601,                // movz x1, #0xC030, lsl #16  ; ioctl request high half
            0xF2800000 | 1 | low << 5, // movk x1, #0x4201|0x4202    ; low half, BINDER_REGISTER or LOOKUP
            0xD2860002,                // movz x2, #0x3000           ; BinderCall record
            0xD28003A8,                // movz x8, #29               ; ioctl
            0xD4000001,                // svc  #0
            0xD2800BA8,                // movz x8, #93               ; exit
            0xD4000001,                // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        let call = 0x2000usize; // file offset of virtual 0x3000
        bytes[call..call + 4].copy_from_slice(&pid.to_le_bytes());
        bytes[call + 24..call + 32].copy_from_slice(&0x3040u64.to_le_bytes());
        bytes[call + 32..call + 40].copy_from_slice(&(name.len() as u64).to_le_bytes());
        let name_offset = 0x2040usize; // file offset of virtual 0x3040
        bytes[name_offset..name_offset + name.len()].copy_from_slice(name.as_bytes());
        let path_offset = 0x2080usize; // file offset of virtual 0x3080
        bytes[path_offset..path_offset + 12].copy_from_slice(b"/dev/binder\0");
        bytes
    }

    /// One hand-assembled guest that opens `/dev/__properties__`, reads up to 64 bytes into virtual `0x3080`, writes
    /// exactly the bytes read to fd 1, and exits zero. The path lives at virtual `0x3040`; the read count returned in
    /// x0 is copied to the write length with `add x2, x0, #0` (`ADD (immediate)` with imm12 zero, Rn x0, Rd x2).
    fn property_reader_elf() -> Vec<u8> {
        let mut bytes = service_elf_skeleton();
        let program: [u32; 17] = [
            0x92800C60, // movn x0, #99              ; AT_FDCWD (-100)
            0xD2860801, // movz x1, #0x3040          ; "/dev/__properties__"
            0xD2800002, // movz x2, #0               ; O_RDONLY
            0xD2800708, // movz x8, #56              ; openat
            0xD4000001, // svc  #0
            0xD2861001, // movz x1, #0x3080          ; read buffer
            0xD2800802, // movz x2, #64              ; read count
            0xD28007E8, // movz x8, #63              ; read
            0xD4000001, // svc  #0
            0x91000002, // add  x2, x0, #0           ; write length = bytes read
            0xD2800020, // movz x0, #1               ; fd 1
            0xD2861001, // movz x1, #0x3080          ; read buffer
            0xD2800808, // movz x8, #64              ; write
            0xD4000001, // svc  #0
            0xD2800000, // movz x0, #0               ; exit 0
            0xD2800BA8, // movz x8, #93              ; exit
            0xD4000001, // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2040..0x2054].copy_from_slice(b"/dev/__properties__\0");
        bytes
    }

    /// One hand-assembled guest: opens `/dev/graphics/fb0` read-write, writes `pixels` at offset zero, exits zero.
    fn framebuffer_writer_elf(pixels: &[u8]) -> Vec<u8> {
        assert!(
            !pixels.is_empty() && pixels.len() <= 0x40,
            "the pixel buffer must fit below the device path"
        );
        let mut bytes = service_elf_skeleton();
        let length_word = 0xD2800002 | ((pixels.len() as u32) << 5); // movz x2, #len ; write count
        let program: [u32; 12] = [
            0x92800C60,  // movn x0, #99     ; AT_FDCWD (-100)
            0xD2861001,  // movz x1, #0x3080 ; "/dev/graphics/fb0"
            0xD2800042,  // movz x2, #2      ; O_RDWR
            0xD2800708,  // movz x8, #56     ; openat
            0xD4000001,  // svc  #0          ; x0 = fd
            0xD2860801,  // movz x1, #0x3040 ; pixel buffer
            length_word, // movz x2, #len    ; write count
            0xD2800808,  // movz x8, #64     ; write
            0xD4000001,  // svc  #0          ; write(fd, buffer, len)
            0xD2800000,  // movz x0, #0      ; exit 0
            0xD2800BA8,  // movz x8, #93     ; exit
            0xD4000001,  // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2080..0x2092].copy_from_slice(b"/dev/graphics/fb0\0");
        bytes[0x2040..0x2040 + pixels.len()].copy_from_slice(pixels);
        bytes
    }

    /// One hand-assembled guest: opens `/dev/graphics/fb0` read-only, writes the bytes it read to fd 1, exits zero.
    fn framebuffer_reader_elf() -> Vec<u8> {
        let mut bytes = service_elf_skeleton();
        let program: [u32; 17] = [
            0x92800C60, // movn x0, #99              ; AT_FDCWD (-100)
            0xD2860801, // movz x1, #0x3040          ; "/dev/graphics/fb0"
            0xD2800002, // movz x2, #0               ; O_RDONLY
            0xD2800708, // movz x8, #56              ; openat
            0xD4000001, // svc  #0
            0xD2861001, // movz x1, #0x3080          ; read buffer
            0xD2800802, // movz x2, #64              ; read count
            0xD28007E8, // movz x8, #63              ; read
            0xD4000001, // svc  #0
            0x91000002, // add  x2, x0, #0           ; write length = bytes read
            0xD2800020, // movz x0, #1               ; fd 1
            0xD2861001, // movz x1, #0x3080          ; read buffer
            0xD2800808, // movz x8, #64              ; write
            0xD4000001, // svc  #0
            0xD2800000, // movz x0, #0               ; exit 0
            0xD2800BA8, // movz x8, #93              ; exit
            0xD4000001, // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2040..0x2052].copy_from_slice(b"/dev/graphics/fb0\0");
        bytes
    }

    /// One hand-assembled guest: opens `/dev/aemu/property_service`, issues one `PROP_SET` ioctl with a
    /// `{name_ptr, name_len, value_ptr, value_len}` record, and exits with the ioctl result. The call record sits at
    /// virtual `0x3000`, the name at `0x3040`, the value at `0x3080`, and the device path at `0x3100`. `movn x0, #99`
    /// is `AT_FDCWD` (-100); the MOVZ/MOVK pair builds `PROP_SET` = `0x4020_5001`.
    fn property_setter_elf(name: &str, value: &str) -> Vec<u8> {
        assert!(
            name.len() <= 0x40 && value.len() <= 0x80,
            "the name and value must fit their guest buffers"
        );
        let mut bytes = service_elf_skeleton();
        let program: [u32; 12] = [
            0x92800C60, // movn x0, #99               ; AT_FDCWD (-100)
            0xD2862001, // movz x1, #0x3100           ; "/dev/aemu/property_service"
            0xD2800042, // movz x2, #2                ; O_RDWR
            0xD2800708, // movz x8, #56               ; openat
            0xD4000001, // svc  #0                    ; x0 = fd
            0xD2A80401, // movz x1, #0x4020, lsl #16  ; PROP_SET high half
            0xF28A0021, // movk x1, #0x5001           ; PROP_SET low half
            0xD2860002, // movz x2, #0x3000           ; PropertySetCall record
            0xD28003A8, // movz x8, #29               ; ioctl
            0xD4000001, // svc  #0                    ; x0 = result
            0xD2800BA8, // movz x8, #93               ; exit
            0xD4000001, // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2008].copy_from_slice(&0x3040u64.to_le_bytes());
        bytes[0x2008..0x2010].copy_from_slice(&(name.len() as u64).to_le_bytes());
        bytes[0x2010..0x2018].copy_from_slice(&0x3080u64.to_le_bytes());
        bytes[0x2018..0x2020].copy_from_slice(&(value.len() as u64).to_le_bytes());
        bytes[0x2040..0x2040 + name.len()].copy_from_slice(name.as_bytes());
        bytes[0x2080..0x2080 + value.len()].copy_from_slice(value.as_bytes());
        bytes[0x2100..0x211B].copy_from_slice(b"/dev/aemu/property_service\0");
        bytes
    }

    /// One hand-assembled guest: opens `/dev/aemu/property_service`, issues one `PROP_GET` for `name` into the
    /// 64-byte buffer at virtual `0x3080`, writes the returned value bytes to fd 1, and exits zero. The record sits
    /// at `0x3000`, the name at `0x3040`, and the path at `0x3100`; the MOVZ/MOVK pair builds `PROP_GET` =
    /// `0xC020_5002`. This fixture assumes the lookup succeeds so the ioctl length can drive the stdout write.
    fn property_getter_elf(name: &str) -> Vec<u8> {
        assert!(name.len() <= 0x40, "the name must fit its guest buffer");
        let mut bytes = service_elf_skeleton();
        let program: [u32; 18] = [
            0x92800C60, // movn x0, #99               ; AT_FDCWD (-100)
            0xD2862001, // movz x1, #0x3100           ; "/dev/aemu/property_service"
            0xD2800042, // movz x2, #2                ; O_RDWR
            0xD2800708, // movz x8, #56               ; openat
            0xD4000001, // svc  #0                    ; x0 = fd
            0xD2B80401, // movz x1, #0xC020, lsl #16  ; PROP_GET high half
            0xF28A0041, // movk x1, #0x5002           ; PROP_GET low half
            0xD2860002, // movz x2, #0x3000           ; PropertyCall record
            0xD28003A8, // movz x8, #29               ; ioctl
            0xD4000001, // svc  #0                    ; x0 = value length
            0xAA0003E2, // mov  x2, x0                ; write length = value length
            0xD2800020, // movz x0, #1                ; fd 1
            0xD2861001, // movz x1, #0x3080           ; value buffer
            0xD2800808, // movz x8, #64               ; write
            0xD4000001, // svc  #0                    ; stdout gets the property value
            0xD2800000, // movz x0, #0                ; exit 0
            0xD2800BA8, // movz x8, #93               ; exit
            0xD4000001, // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2008].copy_from_slice(&0x3040u64.to_le_bytes());
        bytes[0x2008..0x2010].copy_from_slice(&(name.len() as u64).to_le_bytes());
        bytes[0x2010..0x2018].copy_from_slice(&0x3080u64.to_le_bytes());
        bytes[0x2018..0x2020].copy_from_slice(&64u64.to_le_bytes());
        bytes[0x2040..0x2040 + name.len()].copy_from_slice(name.as_bytes());
        bytes[0x2100..0x211B].copy_from_slice(b"/dev/aemu/property_service\0");
        bytes
    }

    /// One hand-assembled launcher guest: opens `/dev/__properties__` read-only, writes the snapshot it read to fd
    /// 1, then opens `/dev/graphics/fb0` read-write and paints `pixels` at offset zero, and exits zero. The property
    /// path sits at `0x3040`, the fb0 path at `0x3060`, the property read buffer at `0x3080`, and the pixel buffer at
    /// `0x3100`. The read count in x0 becomes the write length through `add x2, x0, #0`.
    fn property_reader_framebuffer_writer_elf(pixels: &[u8]) -> Vec<u8> {
        assert!(
            !pixels.is_empty() && pixels.len() <= 0x40,
            "the pixel buffer must fit below the end of the segment"
        );
        let mut bytes = service_elf_skeleton();
        let length_word = 0xD2800002 | ((pixels.len() as u32) << 5); // movz x2, #len ; write count
        let program: [u32; 26] = [
            0x92800C60,  // movn x0, #99     ; AT_FDCWD (-100)
            0xD2860801,  // movz x1, #0x3040 ; "/dev/__properties__"
            0xD2800002,  // movz x2, #0      ; O_RDONLY
            0xD2800708,  // movz x8, #56     ; openat
            0xD4000001,  // svc  #0          ; x0 = fd
            0xD2861001,  // movz x1, #0x3080 ; read buffer
            0xD2800802,  // movz x2, #64     ; read count
            0xD28007E8,  // movz x8, #63     ; read
            0xD4000001,  // svc  #0
            0x91000002,  // add  x2, x0, #0  ; write length = bytes read
            0xD2800020,  // movz x0, #1      ; fd 1
            0xD2861001,  // movz x1, #0x3080 ; read buffer
            0xD2800808,  // movz x8, #64     ; write
            0xD4000001,  // svc  #0          ; stdout gets the property snapshot
            0x92800C60,  // movn x0, #99     ; AT_FDCWD (-100)
            0xD2860C01,  // movz x1, #0x3060 ; "/dev/graphics/fb0"
            0xD2800042,  // movz x2, #2      ; O_RDWR
            0xD2800708,  // movz x8, #56     ; openat
            0xD4000001,  // svc  #0          ; x0 = fb fd
            0xD2862001,  // movz x1, #0x3100 ; pixel buffer
            length_word, // movz x2, #len    ; write count
            0xD2800808,  // movz x8, #64     ; write
            0xD4000001,  // svc  #0          ; paints the launcher frame at offset zero
            0xD2800000,  // movz x0, #0      ; exit 0
            0xD2800BA8,  // movz x8, #93     ; exit
            0xD4000001,  // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2040..0x2054].copy_from_slice(b"/dev/__properties__\0");
        bytes[0x2060..0x2072].copy_from_slice(b"/dev/graphics/fb0\0");
        bytes[0x2100..0x2100 + pixels.len()].copy_from_slice(pixels);
        bytes
    }

    /// One hand-assembled binder client: looks up `name`, patches the returned handle into the `BinderCall` record
    /// at virtual `0x3000`, retargets its payload from the name buffer at `0x3060` to the query buffer at `0x3040`,
    /// and transacts with `code`, exiting with the transaction id. The record's pid sits at `0x3000`, its handle at
    /// `0x3004` (patched by `str w0, [x3, #4]`), its payload pointer at `0x3018`, and its payload length at `0x3020`.
    fn binder_lookup_transact_elf(pid: u32, name: &str, code: u32, query: &str) -> Vec<u8> {
        assert!(
            name.len() <= 0x20 && query.len() <= 0x20 && !name.is_empty() && !query.is_empty(),
            "the name and query must fit their guest buffers"
        );
        let mut bytes = service_elf_skeleton();
        let length_word = 0xD2800004 | ((query.len() as u32) << 5); // movz x4, #len ; payload length
        let program: [u32; 28] = [
            0x92800C60,  // movn x0, #99               ; AT_FDCWD (-100)
            0xD2861001,  // movz x1, #0x3080           ; "/dev/binder"
            0xD2800042,  // movz x2, #2                ; O_RDWR
            0xD2800708,  // movz x8, #56               ; openat
            0xD4000001,  // svc  #0                    ; x0 = fd
            0xD2B80601,  // movz x1, #0xC030, lsl #16  ; BINDER_LOOKUP high half
            0xF2884041,  // movk x1, #0x4202           ; BINDER_LOOKUP low half
            0xD2860002,  // movz x2, #0x3000           ; BinderCall record
            0xD28003A8,  // movz x8, #29               ; ioctl
            0xD4000001,  // svc  #0                    ; x0 = handle
            0xD2860003,  // movz x3, #0x3000           ; record pointer after the syscall
            0xB9000460,  // str  w0, [x3, #4]          ; handle = lookup result
            0xD2860804,  // movz x4, #0x3040           ; query buffer
            0xF9000C64,  // str  x4, [x3, #24]         ; payload_ptr = query
            length_word, // movz x4, #len              ; query length
            0xF9001064,  // str  x4, [x3, #32]         ; payload_len = query length
            0x92800C60,  // movn x0, #99               ; AT_FDCWD (-100)
            0xD2861001,  // movz x1, #0x3080           ; "/dev/binder"
            0xD2800042,  // movz x2, #2                ; O_RDWR
            0xD2800708,  // movz x8, #56               ; openat
            0xD4000001,  // svc  #0                    ; x0 = fd for the transaction
            0xD2B80601,  // movz x1, #0xC030, lsl #16  ; BINDER_TRANSACT high half
            0xF2884061,  // movk x1, #0x4203           ; BINDER_TRANSACT low half
            0xD2860002,  // movz x2, #0x3000           ; patched BinderCall record
            0xD28003A8,  // movz x8, #29               ; ioctl
            0xD4000001,  // svc  #0                    ; x0 = transaction id
            0xD2800BA8,  // movz x8, #93               ; exit with the transaction id
            0xD4000001,  // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2004].copy_from_slice(&pid.to_le_bytes());
        bytes[0x2008..0x200C].copy_from_slice(&code.to_le_bytes());
        bytes[0x2018..0x2020].copy_from_slice(&0x3060u64.to_le_bytes()); // lookup payload: name
        bytes[0x2020..0x2028].copy_from_slice(&(name.len() as u64).to_le_bytes());
        bytes[0x2040..0x2040 + query.len()].copy_from_slice(query.as_bytes());
        bytes[0x2060..0x2060 + name.len()].copy_from_slice(name.as_bytes());
        bytes[0x2080..0x208C].copy_from_slice(b"/dev/binder\0");
        bytes
    }

    /// One hand-assembled package-manager run: drains the first incoming binder transaction for `pid`, copies its
    /// transaction id from the drain output at `0x30C0` into the `BinderCall` record's id slot at `0x3010`
    /// (`ldr x3, [x1]` then `str x3, [x2, #16]`), replies with `answer`, and exits with the reply result. The record
    /// sits at `0x3000`, the answer at `0x3040`, the device path at `0x3080`, and the 16-byte drain record at
    /// `0x30A0` (`{pid, max, out}` with `out` = `0x30C0`).
    fn binder_package_manager_elf(pid: u32, answer: &str) -> Vec<u8> {
        assert!(
            !answer.is_empty() && answer.len() <= 0x40,
            "the answer must fit below the device path"
        );
        let mut bytes = service_elf_skeleton();
        let program: [u32; 26] = [
            0x92800C60, // movn x0, #99              ; AT_FDCWD (-100)
            0xD2861001, // movz x1, #0x3080          ; "/dev/binder"
            0xD2800042, // movz x2, #2               ; O_RDWR
            0xD2800708, // movz x8, #56              ; openat
            0xD4000001, // svc  #0                   ; x0 = fd
            0xD2B80201, // movz x1, #0xC010, lsl #16 ; BINDER_DRAIN_INCOMING high half
            0xF28840E1, // movk x1, #0x4207          ; BINDER_DRAIN_INCOMING low half
            0xD2861402, // movz x2, #0x30A0          ; drain record
            0xD28003A8, // movz x8, #29              ; ioctl
            0xD4000001, // svc  #0                   ; x0 = transactions delivered
            0xD2861801, // movz x1, #0x30C0          ; drain output buffer
            0xF9400023, // ldr  x3, [x1]             ; transaction id at output + 0
            0xD2860002, // movz x2, #0x3000          ; BinderCall record
            0xF9000843, // str  x3, [x2, #16]        ; reply id = drained transaction id
            0x92800C60, // movn x0, #99              ; AT_FDCWD (-100)
            0xD2861001, // movz x1, #0x3080          ; "/dev/binder"
            0xD2800042, // movz x2, #2               ; O_RDWR
            0xD2800708, // movz x8, #56              ; openat
            0xD4000001, // svc  #0                   ; x0 = fd for the reply
            0xD2B80601, // movz x1, #0xC030, lsl #16 ; BINDER_REPLY high half
            0xF28840A1, // movk x1, #0x4205          ; BINDER_REPLY low half
            0xD2860002, // movz x2, #0x3000          ; patched BinderCall record
            0xD28003A8, // movz x8, #29              ; ioctl
            0xD4000001, // svc  #0                   ; x0 = reply result
            0xD2800BA8, // movz x8, #93              ; exit with the reply result
            0xD4000001, // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2004].copy_from_slice(&pid.to_le_bytes());
        bytes[0x2008..0x200C].copy_from_slice(&1u32.to_le_bytes()); // request code 1: resolve a package
        bytes[0x2018..0x2020].copy_from_slice(&0x3040u64.to_le_bytes()); // reply payload: answer
        bytes[0x2020..0x2028].copy_from_slice(&(answer.len() as u64).to_le_bytes());
        bytes[0x2040..0x2040 + answer.len()].copy_from_slice(answer.as_bytes());
        bytes[0x2080..0x208C].copy_from_slice(b"/dev/binder\0");
        bytes[0x20A0..0x20A4].copy_from_slice(&pid.to_le_bytes());
        bytes[0x20A4..0x20A8].copy_from_slice(&1u32.to_le_bytes()); // max = 1 record
        bytes[0x20A8..0x20B0].copy_from_slice(&0x30C0u64.to_le_bytes()); // out = drain output
        bytes
    }

    /// One hand-assembled binder client: drains the first reply for `pid`, then writes the reply payload to fd 1.
    /// The drain record sits at `0x30A0` (`{pid, max, out}` with `out` = `0x30C0`); a reply record at `0x30C0` holds
    /// its payload length at output + 20 (`ldr w2, [x1, #20]`) and its payload bytes at output + 24 (`add x1, x1,
    /// #24`).
    fn binder_reply_reader_elf(pid: u32) -> Vec<u8> {
        let mut bytes = service_elf_skeleton();
        let program: [u32; 19] = [
            0x92800C60, // movn x0, #99              ; AT_FDCWD (-100)
            0xD2861001, // movz x1, #0x3080          ; "/dev/binder"
            0xD2800042, // movz x2, #2               ; O_RDWR
            0xD2800708, // movz x8, #56              ; openat
            0xD4000001, // svc  #0                   ; x0 = fd
            0xD2B80201, // movz x1, #0xC010, lsl #16 ; BINDER_DRAIN_REPLIES high half
            0xF2884101, // movk x1, #0x4208          ; BINDER_DRAIN_REPLIES low half
            0xD2861402, // movz x2, #0x30A0          ; drain record
            0xD28003A8, // movz x8, #29              ; ioctl
            0xD4000001, // svc  #0                   ; x0 = replies delivered
            0xD2861801, // movz x1, #0x30C0          ; drain output buffer
            0xB9401422, // ldr  w2, [x1, #20]        ; reply payload length
            0x91006021, // add  x1, x1, #24          ; reply payload pointer
            0xD2800020, // movz x0, #1               ; fd 1
            0xD2800808, // movz x8, #64              ; write
            0xD4000001, // svc  #0                   ; stdout gets the package manager's answer
            0xD2800000, // movz x0, #0               ; exit 0
            0xD2800BA8, // movz x8, #93              ; exit
            0xD4000001, // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2080..0x208C].copy_from_slice(b"/dev/binder\0");
        bytes[0x20A0..0x20A4].copy_from_slice(&pid.to_le_bytes());
        bytes[0x20A4..0x20A8].copy_from_slice(&1u32.to_le_bytes()); // max = 1 record
        bytes[0x20A8..0x20B0].copy_from_slice(&0x30C0u64.to_le_bytes()); // out = drain output
        bytes
    }

    /// One hand-assembled system_server guest: registers `name` on `/dev/binder` as `pid`, then opens
    /// `/dev/aemu/property_service` and issues one `PROP_SET` for `property` = `value`, exiting with the property
    /// ioctl result. The binder call record sits at `0x3000` (`pid`, `payload_ptr` at `0x3018`, `payload_len` at
    /// `0x3020`), `name` at `0x3040`, and the binder path at `0x3080`. The property record sits at `0x3100`
    /// (`{name_ptr, name_len, value_ptr, value_len}`), `property` at `0x3140`, `value` at `0x3180`, and the
    /// property-service path at `0x31C0`.
    fn system_server_boot_elf(pid: u32, name: &str, property: &str, value: &str) -> Vec<u8> {
        assert!(
            !name.is_empty() && name.len() <= 0x3F && property.len() <= 0x40 && value.len() <= 0x40,
            "the binder name, property name, and value must fit their guest buffers"
        );
        let mut bytes = service_elf_skeleton();
        let program: [u32; 22] = [
            0x92800C60, // movn x0, #99               ; AT_FDCWD (-100)
            0xD2861001, // movz x1, #0x3080           ; "/dev/binder"
            0xD2800042, // movz x2, #2                ; O_RDWR
            0xD2800708, // movz x8, #56               ; openat
            0xD4000001, // svc  #0                    ; x0 = fd
            0xD2B80601, // movz x1, #0xC030, lsl #16  ; BINDER_REGISTER high half
            0xF2884021, // movk x1, #0x4201           ; BINDER_REGISTER low half
            0xD2860002, // movz x2, #0x3000           ; BinderCall record
            0xD28003A8, // movz x8, #29               ; ioctl
            0xD4000001, // svc  #0                    ; x0 = handle
            0x92800C60, // movn x0, #99               ; AT_FDCWD (-100)
            0xD2863801, // movz x1, #0x31C0           ; "/dev/aemu/property_service"
            0xD2800042, // movz x2, #2                ; O_RDWR
            0xD2800708, // movz x8, #56               ; openat
            0xD4000001, // svc  #0                    ; x0 = fd
            0xD2A80401, // movz x1, #0x4020, lsl #16  ; PROP_SET high half
            0xF28A0021, // movk x1, #0x5001           ; PROP_SET low half
            0xD2862002, // movz x2, #0x3100           ; PropertySetCall record
            0xD28003A8, // movz x8, #29               ; ioctl
            0xD4000001, // svc  #0                    ; x0 = property result
            0xD2800BA8, // movz x8, #93               ; exit with the property result
            0xD4000001, // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2000..0x2004].copy_from_slice(&pid.to_le_bytes());
        bytes[0x2018..0x2020].copy_from_slice(&0x3040u64.to_le_bytes()); // binder payload: name
        bytes[0x2020..0x2028].copy_from_slice(&(name.len() as u64).to_le_bytes());
        bytes[0x2040..0x2040 + name.len()].copy_from_slice(name.as_bytes());
        bytes[0x2080..0x208C].copy_from_slice(b"/dev/binder\0");
        bytes[0x2100..0x2108].copy_from_slice(&0x3140u64.to_le_bytes()); // property name pointer
        bytes[0x2108..0x2110].copy_from_slice(&(property.len() as u64).to_le_bytes());
        bytes[0x2110..0x2118].copy_from_slice(&0x3180u64.to_le_bytes()); // property value pointer
        bytes[0x2118..0x2120].copy_from_slice(&(value.len() as u64).to_le_bytes());
        bytes[0x2140..0x2140 + property.len()].copy_from_slice(property.as_bytes());
        bytes[0x2180..0x2180 + value.len()].copy_from_slice(value.as_bytes());
        bytes[0x21C0..0x21DB].copy_from_slice(b"/dev/aemu/property_service\0");
        bytes
    }

    /// One hand-assembled launcher guest: drains the first binder reply for `pid` and writes the reply payload to
    /// fd 1, reads `/dev/__properties__` and writes that snapshot to fd 1 too, then paints `pixels` at offset zero
    /// on `/dev/graphics/fb0`, and exits zero. The property path sits at `0x3040`, the fb0 path at `0x3060`, the
    /// binder path at `0x3080`, the 16-byte drain record at `0x30A0` (output at `0x30C0`), the property read buffer
    /// at `0x3100`, and the pixel buffer at `0x3140`.
    fn launcher_display_elf(pixels: &[u8]) -> Vec<u8> {
        assert!(
            !pixels.is_empty() && pixels.len() <= 0x40,
            "the pixel buffer must fit below the end of the segment"
        );
        let mut bytes = service_elf_skeleton();
        let length_word = 0xD2800002 | ((pixels.len() as u32) << 5); // movz x2, #len ; write count
        let program: [u32; 42] = [
            0x92800C60,  // movn x0, #99              ; AT_FDCWD (-100)
            0xD2861001,  // movz x1, #0x3080          ; "/dev/binder"
            0xD2800042,  // movz x2, #2               ; O_RDWR
            0xD2800708,  // movz x8, #56              ; openat
            0xD4000001,  // svc  #0                   ; x0 = fd
            0xD2B80201,  // movz x1, #0xC010, lsl #16 ; BINDER_DRAIN_REPLIES high half
            0xF2884101,  // movk x1, #0x4208          ; BINDER_DRAIN_REPLIES low half
            0xD2861402,  // movz x2, #0x30A0          ; drain record
            0xD28003A8,  // movz x8, #29              ; ioctl
            0xD4000001,  // svc  #0                   ; x0 = replies delivered
            0xD2861801,  // movz x1, #0x30C0          ; drain output buffer
            0xB9401422,  // ldr  w2, [x1, #20]        ; reply payload length
            0x91006021,  // add  x1, x1, #24          ; reply payload pointer
            0xD2800020,  // movz x0, #1               ; fd 1
            0xD2800808,  // movz x8, #64              ; write
            0xD4000001,  // svc  #0                   ; stdout gets the package manager's answer
            0x92800C60,  // movn x0, #99              ; AT_FDCWD (-100)
            0xD2860801,  // movz x1, #0x3040          ; "/dev/__properties__"
            0xD2800002,  // movz x2, #0               ; O_RDONLY
            0xD2800708,  // movz x8, #56              ; openat
            0xD4000001,  // svc  #0                   ; x0 = fd
            0xD2862001,  // movz x1, #0x3100          ; read buffer
            0xD2800802,  // movz x2, #64              ; read count
            0xD28007E8,  // movz x8, #63              ; read
            0xD4000001,  // svc  #0
            0x91000002,  // add  x2, x0, #0           ; write length = bytes read
            0xD2800020,  // movz x0, #1               ; fd 1
            0xD2862001,  // movz x1, #0x3100          ; read buffer
            0xD2800808,  // movz x8, #64              ; write
            0xD4000001,  // svc  #0                   ; stdout gets the property snapshot
            0x92800C60,  // movn x0, #99              ; AT_FDCWD (-100)
            0xD2860C01,  // movz x1, #0x3060          ; "/dev/graphics/fb0"
            0xD2800042,  // movz x2, #2               ; O_RDWR
            0xD2800708,  // movz x8, #56              ; openat
            0xD4000001,  // svc  #0                   ; x0 = fb fd
            0xD2862801,  // movz x1, #0x3140          ; pixel buffer
            length_word, // movz x2, #len             ; write count
            0xD2800808,  // movz x8, #64              ; write
            0xD4000001,  // svc  #0                   ; paints the launcher frame at offset zero
            0xD2800000,  // movz x0, #0               ; exit 0
            0xD2800BA8,  // movz x8, #93              ; exit
            0xD4000001,  // svc  #0
        ];
        for (index, word) in program.iter().enumerate() {
            bytes[0x1000 + index * 4..0x1004 + index * 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[0x2040..0x2054].copy_from_slice(b"/dev/__properties__\0");
        bytes[0x2060..0x2072].copy_from_slice(b"/dev/graphics/fb0\0");
        bytes[0x2080..0x208C].copy_from_slice(b"/dev/binder\0");
        bytes[0x20A0..0x20A4].copy_from_slice(&20u32.to_le_bytes());
        bytes[0x20A4..0x20A8].copy_from_slice(&1u32.to_le_bytes()); // max = 1 record
        bytes[0x20A8..0x20B0].copy_from_slice(&0x30C0u64.to_le_bytes()); // out = drain output
        bytes[0x2140..0x2140 + pixels.len()].copy_from_slice(pixels);
        bytes
    }

    #[test]
    fn parse_keeps_service_order_options_and_action_commands() {
        let text = concat!(
            "# the chain\n\nservice servicemanager /system/bin/servicemanager\n\tclass core\n\tuser system\n",
            "service witness /system/bin/witness one two\n\tdisabled\n\toneshot\n",
            "on boot\n\tclass_start core\n\tstart witness\non boot\n\tstart servicemanager\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        assert_eq!(2, supervisor.services().len());
        assert_eq!("servicemanager", supervisor.services()[0].name());
        assert_eq!("/system/bin/servicemanager", supervisor.services()[0].command());
        assert!(supervisor.services()[0].arguments().is_empty());
        assert_eq!(vec!["core".to_string()], supervisor.services()[0].class_names());
        assert!(!supervisor.services()[0].disabled());
        assert!(!supervisor.services()[0].oneshot());
        assert_eq!("witness", supervisor.services()[1].name());
        assert_eq!(vec!["one".to_string(), "two".to_string()], supervisor.services()[1].arguments());
        assert_eq!(
            vec!["/system/bin/witness".to_string(), "one".to_string(), "two".to_string()],
            supervisor.services()[1].argv()
        );
        assert_eq!(vec!["default".to_string()], supervisor.services()[1].class_names());
        assert!(supervisor.services()[1].disabled());
        assert!(supervisor.services()[1].oneshot());
        assert_eq!(1, supervisor.ignored_option_lines());
        assert_eq!(2, supervisor.actions().len());
        assert_eq!("boot", supervisor.actions()[0].trigger());
        assert_eq!(
            vec![Command::ClassStart("core".to_string()), Command::Start("witness".to_string())],
            supervisor.actions()[0].commands().to_vec()
        );
        assert_eq!(
            vec![Command::Start("servicemanager".to_string())],
            supervisor.actions()[1].commands().to_vec()
        );
        let enabled = Supervisor::parse("service a /bin/a\n\tdisabled\non boot\n\tenable a\n\tclass_start default\n")
            .expect("an enable action parses");
        assert_eq!(
            vec![Command::Enable("a".to_string()), Command::ClassStart("default".to_string())],
            enabled.actions()[0].commands().to_vec()
        );
        let sets = Supervisor::parse("service a /bin/a\non boot\n\tsetprop ro.demo yes\n\tstart a\n").expect("a setprop action parses");
        assert_eq!(
            vec![
                Command::SetProp {
                    name: "ro.demo".to_string(),
                    value: "yes".to_string(),
                },
                Command::Start("a".to_string()),
            ],
            sets.actions()[0].commands().to_vec()
        );
        let nested = Supervisor::parse("on boot\n\ttrigger late\non late\n\tstart a\nservice a /bin/a\n").expect("a trigger action parses");
        assert_eq!(vec![Command::Trigger("late".to_string())], nested.actions()[0].commands().to_vec());
        let property =
            Supervisor::parse("on property:sys.boot_completed=1\n\tstart a\nservice a /bin/a\n").expect("a property trigger parses");
        assert_eq!("property:sys.boot_completed=1", property.actions()[0].trigger());
        assert_eq!(None, property.actions()[0].event_trigger());
        assert_eq!(
            vec![("sys.boot_completed", "1")],
            property.actions()[0].property_triggers().collect::<Vec<_>>()
        );
        let wildcard =
            Supervisor::parse("on property:sys.usb.config=*\n\tstart a\nservice a /bin/a\n").expect("a wildcard property trigger parses");
        assert_eq!("property:sys.usb.config=*", wildcard.actions()[0].trigger());
        assert_eq!(None, wildcard.actions()[0].event_trigger());
        assert_eq!(
            vec![("sys.usb.config", "*")],
            wildcard.actions()[0].property_triggers().collect::<Vec<_>>()
        );
        let wildcard_compound =
            Supervisor::parse("on boot && property:demo.mode=* && property:demo.ready=1\n\tstart a\nservice a /bin/a\n")
                .expect("a compound trigger with a wildcard parses");
        assert_eq!(
            vec![("demo.mode", "*"), ("demo.ready", "1")],
            wildcard_compound.actions()[0].property_triggers().collect::<Vec<_>>()
        );
        assert_eq!(Some("boot"), nested.actions()[0].event_trigger());
        assert_eq!(0, nested.actions()[0].property_triggers().count());
        let equals = Supervisor::parse("on property:demo.name=value=with=equals\n").expect("a value keeps later equals");
        assert_eq!(
            vec![("demo.name", "value=with=equals")],
            equals.actions()[0].property_triggers().collect::<Vec<_>>()
        );
        let compound = Supervisor::parse("on boot && property:demo.ready=1 && property:demo.mode=fast\n\tstart a\nservice a /bin/a\n")
            .expect("a compound trigger parses");
        assert_eq!(
            "boot && property:demo.ready=1 && property:demo.mode=fast",
            compound.actions()[0].trigger()
        );
        assert_eq!(Some("boot"), compound.actions()[0].event_trigger());
        assert_eq!(
            vec![("demo.ready", "1"), ("demo.mode", "fast")],
            compound.actions()[0].property_triggers().collect::<Vec<_>>()
        );
        let property_only = Supervisor::parse("on property:a=1 && property:b=2\n").expect("a compound property trigger parses");
        assert_eq!(None, property_only.actions()[0].event_trigger());
        assert_eq!(
            vec![("a", "1"), ("b", "2")],
            property_only.actions()[0].property_triggers().collect::<Vec<_>>()
        );
        let event_last =
            Supervisor::parse("on property:a=1 && boot\n\tstart a\nservice a /bin/a\n").expect("an event trigger may come last");
        assert_eq!(Some("boot"), event_last.actions()[0].event_trigger());
        assert_eq!(vec![("a", "1")], event_last.actions()[0].property_triggers().collect::<Vec<_>>());
        let empty = Supervisor::parse("on boot\n").expect("a bare trigger parses");
        assert!(empty.services().is_empty());
        assert_eq!(1, empty.actions().len());
        assert!(empty.actions()[0].commands().is_empty());
    }

    #[test]
    fn parse_accepts_multiple_and_repeated_class_options() {
        let multi = Supervisor::parse(concat!(
            "service a /bin/a\n",
            "\tclass graphics core core\n",
            "on boot\n",
            "\tclass_start graphics\n",
        ))
        .expect("a multi-class service parses");
        assert_eq!(vec!["core".to_string(), "graphics".to_string()], multi.services()[0].class_names());
        assert!(multi.services()[0].has_class("core"));
        assert!(multi.services()[0].has_class("graphics"));
        assert!(!multi.services()[0].has_class("default"));
        let replaced = Supervisor::parse(concat!("service a /bin/a\n", "\tclass core\n", "\tclass graphics\n",))
            .expect("a repeated class option replaces earlier names");
        assert_eq!(vec!["graphics".to_string()], replaced.services()[0].class_names());
        assert!(!replaced.services()[0].has_class("core"));
    }

    #[test]
    fn parse_refuses_special_setprop_names_at_parse_time() {
        let cases = [
            ("ctl.start", "cannot set ctl. properties"),
            ("ctl.stop", "cannot set ctl. properties"),
            ("ctl.restart", "cannot set ctl. properties"),
            ("ctl.any", "cannot set ctl. properties"),
            ("selinux.restorecon_recursive", "restorecon is outside the supported subset"),
            ("sys.powerctl", "power control is not modeled"),
            ("persist.demo", "persistent and next-boot properties are not modeled"),
            ("next_boot.demo", "persistent and next-boot properties are not modeled"),
        ];
        for (name, expected) in cases {
            let text = format!("service a /bin/a\non boot\n\tsetprop {name} 1\n");
            let error = Supervisor::parse(&text)
                .expect_err("a special setprop name fails closed")
                .to_string();
            assert!(error.contains(expected), "setprop {name}: {error}");
        }
    }

    #[test]
    fn parse_refuses_everything_outside_the_subset() {
        assert!(Supervisor::parse("run boot\n").is_err());
        assert!(Supervisor::parse("service\n").is_err());
        assert!(Supervisor::parse("service onlyname\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\nservice a /bin/b\n").is_err());
        assert!(Supervisor::parse(&format!("service {} /bin/a\n", "n".repeat(MAX_SERVICE_NAME + 1))).is_err());
        let many = (0..=MAX_SERVICES)
            .map(|index| format!("service s{index} /bin/s{index}\n"))
            .collect::<String>();
        assert!(Supervisor::parse(&many).is_err());
        let options = "\tuser root\n".repeat(MAX_OPTION_LINES + 1);
        assert!(Supervisor::parse(&format!("service a /bin/a\n{options}")).is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tclass\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tclass core\n\tclass\n").is_err());
        let classes = (0..=MAX_SERVICE_CLASSES)
            .map(|index| format!("c{index}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(Supervisor::parse(&format!("service a /bin/a\n\tclass {classes}\n")).is_err());
        assert!(Supervisor::parse(&format!("service a /bin/a\n\tclass {}\n", "c".repeat(MAX_SERVICE_NAME + 1))).is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tclass core\n\tclass graphics\non boot\n\tclass_start core\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tdisabled extra\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\toneshot extra\n").is_err());
        assert!(Supervisor::parse("\tstart a\n").is_err());
        assert!(Supervisor::parse("on boot extra\n").is_err());
        assert!(Supervisor::parse("on boot!\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\trestart a\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tstart\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tstart a b\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tstart missing\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tclass_start missing\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tenable missing\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tenable\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tenable a b\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tenable a\n").is_err());
        assert!(Supervisor::parse(&format!(
            "service a /bin/a\non boot\n\tenable {}\n",
            "n".repeat(MAX_SERVICE_NAME + 1)
        ))
        .is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tsetprop onlyname\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tsetprop name value extra\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\non boot\n\tsetprop bad!name value\n").is_err());
        assert!(Supervisor::parse(&format!("service a /bin/a\non boot\n\tsetprop name {}\n", "x".repeat(93))).is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tsetprop name value\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\ttrigger late\n").is_err());
        assert!(Supervisor::parse("on boot\n\ttrigger missing\n").is_err());
        assert!(Supervisor::parse("on boot\n\ttrigger\n").is_err());
        assert!(Supervisor::parse("on boot\n\ttrigger late extra\n").is_err());
        assert!(Supervisor::parse("on boot\n\ttrigger bad!\n").is_err());
        assert!(Supervisor::parse("on property:sys.boot_completed\n").is_err());
        assert!(Supervisor::parse("on property:=1\n").is_err());
        assert!(Supervisor::parse("on property:bad!name=1\n").is_err());
        assert!(Supervisor::parse("on property:name=\n").is_err());
        assert!(Supervisor::parse("on property:=*\n").is_err());
        assert!(Supervisor::parse("on property:*=*\n").is_err());
        assert!(Supervisor::parse("on property:name=**\n").is_err());
        assert!(Supervisor::parse("on property:name=*x\n").is_err());
        assert!(Supervisor::parse("on property:name=x*\n").is_err());
        assert!(Supervisor::parse("on property:name=x*y\n").is_err());
        assert!(Supervisor::parse("on property:sys.*=1\n").is_err());
        assert!(Supervisor::parse("on property:name=* && property:name=1\n").is_err());
        assert!(Supervisor::parse("on property:name=value extra\n").is_err());
        assert!(Supervisor::parse("on property:name=\u{1}\n").is_err());
        assert!(Supervisor::parse(&format!("on property:name={}\n", "x".repeat(93))).is_err());
        assert!(Supervisor::parse("on boot\n\ttrigger property:name=value\n").is_err());
        assert!(Supervisor::parse("on && boot\n").is_err());
        assert!(Supervisor::parse("on boot &&\n").is_err());
        assert!(Supervisor::parse("on boot init\n").is_err());
        assert!(Supervisor::parse("on boot && init\n").is_err());
        assert!(Supervisor::parse("on boot && && init\n").is_err());
        assert!(Supervisor::parse("on boot && property:a=1 && property:a=2\n").is_err());
        assert!(Supervisor::parse("on property:a=1 && property:bad!name=2\n").is_err());
        let too_many = (0..=MAX_ACTION_TRIGGERS)
            .map(|index| format!("property:p{index}=1"))
            .collect::<Vec<_>>()
            .join(" && ");
        assert!(Supervisor::parse(&format!("on {too_many}\n")).is_err());
        assert!(Supervisor::parse(&format!("on boot && {too_many}\n")).is_err());
        let allowed = (0..MAX_ACTION_TRIGGERS)
            .map(|index| format!("property:p{index}=1"))
            .collect::<Vec<_>>()
            .join(" && ");
        assert!(
            Supervisor::parse(&format!("on {allowed}\n")).is_ok(),
            "exactly MAX_ACTION_TRIGGERS triggers parse"
        );
        assert!(Supervisor::parse("service a /bin/a\n\tstart a\n").is_err());
        assert!(Supervisor::parse("service a /bin/a\n\tclass_start default\n").is_err());
        let commands = "\tstart a\n".repeat(MAX_ACTION_COMMANDS + 1);
        assert!(Supervisor::parse(&format!("service a /bin/a\non boot\n{commands}")).is_err());
        let actions = "on boot\n".repeat(MAX_ACTIONS + 1);
        assert!(Supervisor::parse(&actions).is_err());
    }

    #[test]
    fn parse_files_imports_in_place_and_validates_actions_across_files() {
        let mut files = BTreeMap::new();
        files.insert(
            "/system/etc/init/hw/init.rc".to_string(),
            concat!(
                "service alpha /bin/alpha\n",
                "on boot\n\tstart alpha\n\tclass_start later\n",
                "import /system/etc/init/extra.rc\n",
                "service omega /bin/omega\n",
            )
            .to_string(),
        );
        files.insert(
            "/system/etc/init/extra.rc".to_string(),
            concat!("service beta /bin/beta\n\tclass later\n", "on boot\n\tstart beta\n",).to_string(),
        );
        let supervisor = Supervisor::parse_files(&files, "/system/etc/init/hw/init.rc").expect("the files parse");
        let names: Vec<&str> = supervisor.services().iter().map(ServiceSpec::name).collect();
        assert_eq!(vec!["alpha", "beta", "omega"], names);
        assert_eq!(2, supervisor.actions().len());
        assert_eq!("boot", supervisor.actions()[1].trigger());
        assert_eq!(
            vec![Command::Start("beta".to_string())],
            supervisor.actions()[1].commands().to_vec()
        );
        let mut programs = BTreeMap::new();
        programs.insert("alpha".to_string(), service_elf(b"OK!\n", 0));
        programs.insert("beta".to_string(), service_elf(b"OK!\n", 0));
        programs.insert("omega".to_string(), service_elf(b"BAD\n", 9));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        let started: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["alpha", "beta"], started);
        assert!(report.all_succeeded());
    }

    #[test]
    fn parse_files_rejects_malformed_and_missing_imports() {
        let mut files = BTreeMap::new();
        files.insert("/init.rc".to_string(), "import relative.rc\n".to_string());
        assert!(Supervisor::parse_files(&files, "/init.rc").is_err());
        files.insert("/init.rc".to_string(), "import /a/../b.rc\n".to_string());
        assert!(Supervisor::parse_files(&files, "/init.rc").is_err());
        files.insert("/init.rc".to_string(), "import /a/*.rc\n".to_string());
        assert!(Supervisor::parse_files(&files, "/init.rc").is_err());
        files.insert("/init.rc".to_string(), "import /a/${ro.hardware}.rc\n".to_string());
        assert!(Supervisor::parse_files(&files, "/init.rc").is_err());
        files.insert("/init.rc".to_string(), "import\n".to_string());
        assert!(Supervisor::parse_files(&files, "/init.rc").is_err());
        files.insert("/init.rc".to_string(), "import /a.rc /b.rc\n".to_string());
        assert!(Supervisor::parse_files(&files, "/init.rc").is_err());
        files.insert("/init.rc".to_string(), "service a /bin/a\n\timport /a.rc\n".to_string());
        assert!(Supervisor::parse_files(&files, "/init.rc").is_err());
        files.insert("/init.rc".to_string(), "import /missing.rc\n".to_string());
        let error = Supervisor::parse_files(&files, "/init.rc").unwrap_err().to_string();
        assert!(error.contains("/missing.rc"), "the missing import is named: {error}");
        files.insert("/init.rc".to_string(), "import /a.rc\n".to_string());
        files.insert("/a.rc".to_string(), "import /init.rc\n".to_string());
        let error = Supervisor::parse_files(&files, "/init.rc").unwrap_err().to_string();
        assert!(error.contains("repeats or cycles"), "the cycle is named: {error}");
        files.insert("/init.rc".to_string(), "service a /bin/a\n".to_string());
        assert!(Supervisor::parse("import /a.rc\n").is_err());
        assert!(Supervisor::parse_files(&files, "relative/init.rc").is_err());
        let error = Supervisor::parse_files(&files, "/absent.rc").unwrap_err().to_string();
        assert!(error.contains("/absent.rc"), "the missing root is named: {error}");
    }

    #[test]
    fn parse_loaded_imports_depth_first_and_fails_closed() {
        let mut files = BTreeMap::new();
        files.insert(
            "/system/etc/init/extra.rc".to_string(),
            "service extra /system/bin/extra\n".to_string(),
        );
        let mut loaded = Vec::new();
        let supervisor = Supervisor::parse_loaded(
            "/init.rc",
            "service first /system/bin/first\nimport /system/etc/init/extra.rc\non boot\n\tstart first\n\tstart extra\n",
            |target| {
                loaded.push(target.to_string());
                files.get(target).cloned().ok_or_else(|| Error::new(format!("missing `{target}`")))
            },
        )
        .expect("the loaded import parses");
        assert_eq!(vec!["/system/etc/init/extra.rc".to_string()], loaded);
        assert_eq!(2, supervisor.services().len());
        assert_eq!("extra", supervisor.services()[1].name());
        assert_eq!(vec!["/system/bin/extra".to_string()], supervisor.services()[1].argv());
        assert_eq!(
            vec![Command::Start("first".to_string()), Command::Start("extra".to_string())],
            supervisor.actions()[0].commands().to_vec()
        );

        let mut calls = 0usize;
        let error = Supervisor::parse_loaded("/init.rc", "import relative.rc\n", |_| {
            calls += 1;
            Ok(String::new())
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("must be absolute"), "{error}");
        assert_eq!(0, calls, "an invalid import path never reaches the loader");

        let mut seen = Vec::new();
        let error = Supervisor::parse_loaded("/init.rc", "import /a.rc\n", |target| {
            seen.push(target.to_string());
            match target {
                "/a.rc" => Ok("import /init.rc\n".to_string()),
                _ => Ok(String::new()),
            }
        })
        .unwrap_err()
        .to_string();
        assert_eq!(vec!["/a.rc".to_string()], seen);
        assert!(error.contains("repeats or cycles"), "{error}");

        let error = Supervisor::parse_loaded("/init.rc", "import /gone.rc\n", |target| {
            let message = format!("no file {target}");
            Err(Error::new(message))
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("imported init.rc `/gone.rc`"), "{error}");
        assert!(error.contains("no file /gone.rc"), "{error}");
    }

    #[test]
    fn parse_files_enforces_file_count_and_import_depth_bounds() {
        let mut files = BTreeMap::new();
        let mut root = String::new();
        for index in 0..MAX_IMPORT_FILES {
            let path = format!("/import{index}.rc");
            root.push_str(&format!("import {path}\n"));
            files.insert(path, String::new());
        }
        files.insert("/init.rc".to_string(), root);
        assert!(
            Supervisor::parse_files(&files, "/init.rc").is_err(),
            "root plus {MAX_IMPORT_FILES} imports exceeds the file bound"
        );
        let mut files = BTreeMap::new();
        let mut root = String::new();
        for index in 0..MAX_IMPORT_FILES - 1 {
            let path = format!("/import{index}.rc");
            root.push_str(&format!("import {path}\n"));
            files.insert(path, String::new());
        }
        files.insert("/init.rc".to_string(), root);
        assert!(
            Supervisor::parse_files(&files, "/init.rc").is_ok(),
            "root plus MAX_IMPORT_FILES - 1 imports stays within the bound"
        );
        let mut files = BTreeMap::new();
        files.insert("/f0".to_string(), "import /f1\n".to_string());
        for depth in 1..=MAX_IMPORT_DEPTH {
            files.insert(format!("/f{depth}"), format!("import /f{}\n", depth + 1));
        }
        files.insert(format!("/f{}", MAX_IMPORT_DEPTH + 1), String::new());
        assert!(
            Supervisor::parse_files(&files, "/f0").is_err(),
            "an import chain beyond MAX_IMPORT_DEPTH fails closed"
        );
        assert!(files.remove(&format!("/f{}", MAX_IMPORT_DEPTH + 1)).is_some());
        files.insert(format!("/f{MAX_IMPORT_DEPTH}"), String::new());
        assert!(
            Supervisor::parse_files(&files, "/f0").is_ok(),
            "a chain of MAX_IMPORT_DEPTH imports is allowed"
        );
    }

    #[test]
    fn run_trigger_queues_matching_property_actions_after_the_current_event() {
        let text = concat!(
            "service first /system/bin/first\n",
            "service second /system/bin/second\n",
            "service untouched /system/bin/untouched\n",
            "on boot\n\tsetprop demo.ready 1\n\tstart first\n",
            "on property:demo.ready=1\n\tsetprop demo.late 2\n",
            "on property:demo.ready=1\n\tstart second\n",
            "on property:demo.ready=0\n\tstart untouched\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("first".to_string(), property_reader_elf());
        programs.insert("second".to_string(), property_reader_elf());
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the property action runs");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["first", "second"], names, "only the exact matching property action ran");
        assert_eq!(b"demo.ready=1\n", report.started()[0].stdout());
        assert_eq!(b"demo.late=2\ndemo.ready=1\n", report.started()[1].stdout());
        assert_eq!(Some("1"), properties.get("demo.ready"));
        assert_eq!(Some("2"), properties.get("demo.late"));
    }

    #[test]
    fn run_trigger_queues_a_property_event_even_when_the_value_is_unchanged() {
        let supervisor = Supervisor::parse(concat!(
            "service once /system/bin/once\n",
            "on boot\n\tsetprop demo.fixed 1\n\tsetprop demo.fixed 1\n",
            "on property:demo.fixed=1\n\tstart once\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("once".to_string(), service_elf(b"ONCE", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        assert_eq!(1, report.started().len());
        assert_eq!(b"ONCE", report.started()[0].stdout());
    }

    #[test]
    fn run_trigger_fails_closed_on_a_property_trigger_cycle() {
        let supervisor = Supervisor::parse(concat!(
            "on boot\n\tsetprop loop.a 1\n",
            "on property:loop.a=1\n\tsetprop loop.b 2\n",
            "on property:loop.b=2\n\tsetprop loop.a 1\n",
        ))
        .expect("the subset parses");
        let error = supervisor.run(&BTreeMap::new(), 10_000).unwrap_err().to_string();
        assert!(error.contains("processed more than"), "the event bound is named: {error}");
    }

    #[test]
    fn run_trigger_checks_compound_event_property_conditions_when_the_event_is_processed() {
        let text = concat!(
            "service late /system/bin/late\n",
            "on boot\n\tsetprop demo.flag 1\n",
            "on boot && property:demo.flag=1\n\tstart late\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("late".to_string(), service_elf(b"LATE", 0));
        let empty = supervisor.run(&programs, 10_000).expect("boot runs without the condition");
        assert!(
            empty.started().is_empty(),
            "a property set during boot does not revive the past boot event"
        );
        let mut seeded = PropertyStore::new();
        seeded.set("demo.flag", "1").expect("a legal seed property");
        let mut binder = BinderBroker::new();
        let seeded_report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut seeded)
            .expect("a property already true when boot fires runs the compound action");
        assert_eq!(1, seeded_report.started().len());
        assert_eq!("late", seeded_report.started()[0].name());
        assert_eq!(b"LATE", seeded_report.started()[0].stdout());
    }

    #[test]
    fn run_trigger_runs_a_wildcard_property_action_for_any_stored_value() {
        let supervisor = Supervisor::parse(concat!(
            "service watcher /system/bin/watcher\n",
            "on boot\n\tsetprop demo.value first\n",
            "on property:demo.value=*\n\tstart watcher\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("watcher".to_string(), property_reader_elf());
        let report = supervisor.run(&programs, 10_000).expect("the wildcard property action runs");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["watcher"], names);
        assert_eq!(b"demo.value=first\n", report.started()[0].stdout());
    }

    #[test]
    fn run_trigger_requires_a_wildcard_property_to_be_set_for_an_event_condition() {
        let supervisor = Supervisor::parse(concat!(
            "service late /system/bin/late\n",
            "on boot\n\tsetprop demo.flag 1\n",
            "on boot && property:demo.flag=*\n\tstart late\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("late".to_string(), service_elf(b"LATE", 0));
        let empty = supervisor.run(&programs, 10_000).expect("boot runs without the condition");
        assert!(
            empty.started().is_empty(),
            "a property set during boot does not revive the past boot event"
        );
        let mut seeded = PropertyStore::new();
        seeded.set("demo.flag", "1").expect("a legal seed property");
        let mut binder = BinderBroker::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut seeded)
            .expect("a set property satisfies the wildcard at boot");
        assert_eq!(1, report.started().len());
        assert_eq!("late", report.started()[0].name());
        assert_eq!(b"LATE", report.started()[0].stdout());
    }

    #[test]
    fn run_trigger_checks_a_compound_wildcard_condition_against_the_store() {
        let missing = concat!(
            "service combo /system/bin/combo\n",
            "on boot\n\tsetprop demo.a first\n",
            "on property:demo.a=* && property:demo.b=2\n\tstart combo\n",
        );
        let supervisor = Supervisor::parse(missing).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("combo".to_string(), service_elf(b"BAD!", 9));
        let report = supervisor
            .run(&programs, 10_000)
            .expect("the unsatisfied wildcard event is dropped");
        assert!(report.started().is_empty());
        let both = concat!(
            "service combo /system/bin/combo\n",
            "on boot\n\tsetprop demo.a first\n\tsetprop demo.b 2\n",
            "on property:demo.a=* && property:demo.b=2\n\tstart combo\n",
        );
        let supervisor = Supervisor::parse(both).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("combo".to_string(), property_reader_elf());
        let report = supervisor.run(&programs, 10_000).expect("the satisfied wildcard event runs");
        assert_eq!(1, report.started().len());
        assert_eq!(b"demo.a=first\ndemo.b=2\n", report.started()[0].stdout());
    }

    #[test]
    fn run_trigger_runs_compound_event_actions_in_file_order_with_plain_ones() {
        let text = concat!(
            "service first /system/bin/first\n",
            "service second /system/bin/second\n",
            "service third /system/bin/third\n",
            "on boot\n\tstart first\n",
            "on boot && property:demo.flag=1\n\tstart second\n",
            "on boot\n\tstart third\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        let mut programs = BTreeMap::new();
        for name in ["first", "second", "third"] {
            programs.insert(name.to_string(), service_elf(b"OK!!", 0));
        }
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        properties.set("demo.flag", "1").expect("a legal seed property");
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the compound boot action runs in file order");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["first", "second", "third"], names);
    }

    #[test]
    fn run_trigger_runs_a_compound_property_action_from_either_matching_change() {
        let a_first = concat!(
            "service combo /system/bin/combo\n",
            "on boot\n\tsetprop demo.a 1\n",
            "on property:demo.a=1\n\tsetprop demo.b 2\n",
            "on property:demo.a=1 && property:demo.b=2\n\tstart combo\n",
        );
        let b_first = concat!(
            "service combo /system/bin/combo\n",
            "on boot\n\tsetprop demo.b 2\n",
            "on property:demo.b=2\n\tsetprop demo.a 1\n",
            "on property:demo.a=1 && property:demo.b=2\n\tstart combo\n",
        );
        for text in [a_first, b_first] {
            let supervisor = Supervisor::parse(text).expect("the subset parses");
            let mut programs = BTreeMap::new();
            programs.insert("combo".to_string(), property_reader_elf());
            let mut binder = BinderBroker::new();
            let mut properties = PropertyStore::new();
            let report = supervisor
                .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
                .expect("the compound property action runs");
            let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
            assert_eq!(vec!["combo"], names);
            assert_eq!(b"demo.a=1\ndemo.b=2\n", report.started()[0].stdout());
            assert_eq!((Some("1"), Some("2")), (properties.get("demo.a"), properties.get("demo.b")));
        }
    }

    #[test]
    fn run_trigger_drops_a_property_change_whose_compound_conditions_fail() {
        let supervisor = Supervisor::parse(concat!(
            "service combo /system/bin/combo\n",
            "on boot\n\tsetprop demo.a 1\n",
            "on property:demo.a=1 && property:demo.b=2\n\tstart combo\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("combo".to_string(), service_elf(b"BAD!", 9));
        let report = supervisor.run(&programs, 10_000).expect("an unsatisfied property event is dropped");
        assert!(report.started().is_empty());
        assert!(!report.all_succeeded());
    }

    #[test]
    fn run_trigger_checks_a_queued_property_change_against_its_captured_value() {
        let supervisor = Supervisor::parse(concat!(
            "service combo /system/bin/combo\n",
            "on boot\n\tsetprop demo.b 2\n\tsetprop demo.a 1\n\tsetprop demo.a 2\n",
            "on property:demo.a=1 && property:demo.b=2\n\tstart combo\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("combo".to_string(), property_reader_elf());
        let report = supervisor
            .run(&programs, 10_000)
            .expect("the queued change still matches its captured value");
        assert_eq!(1, report.started().len());
        assert_eq!(b"demo.a=2\ndemo.b=2\n", report.started()[0].stdout());
    }

    #[test]
    fn run_trigger_queues_nested_triggers_after_the_current_event() {
        let text = concat!(
            "service first /system/bin/first\n",
            "service second /system/bin/second\n",
            "on boot\n\tsetprop boot.step 1\n\ttrigger late\n\tstart first\n",
            "on late\n\tsetprop late.step 2\n\tstart second\n\tstart first\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("first".to_string(), property_reader_elf());
        programs.insert("second".to_string(), property_reader_elf());
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the nested triggers run");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["first", "second"], names, "a repeated start across events is a no-op");
        assert_eq!(
            b"boot.step=1\n",
            report.started()[0].stdout(),
            "late setprop is still queued while first runs"
        );
        assert_eq!(b"boot.step=1\nlate.step=2\n", report.started()[1].stdout());
        assert_eq!(Some("1"), properties.get("boot.step"));
        assert_eq!(Some("2"), properties.get("late.step"));
    }

    #[test]
    fn run_trigger_fails_closed_on_a_trigger_cycle() {
        let supervisor = Supervisor::parse("on boot\n\ttrigger loop\non loop\n\ttrigger boot\n").expect("the subset parses");
        let error = supervisor.run(&BTreeMap::new(), 10_000).unwrap_err().to_string();
        assert!(error.contains("trigger queue"), "the trigger bound is named: {error}");
    }

    #[test]
    fn run_trigger_fails_closed_when_the_pending_trigger_queue_is_full() {
        // Three `on boot` blocks each stay within MAX_ACTION_COMMANDS; together they queue more than
        // MAX_TRIGGER_EVENTS pending `loop` events before the first one is popped.
        let mut text = String::new();
        for _ in 0..3 {
            text.push_str("on boot\n");
            for _ in 0..MAX_ACTION_COMMANDS {
                text.push_str("\ttrigger loop\n");
            }
        }
        text.push_str("on loop\n");
        let supervisor = Supervisor::parse(&text).expect("the subset parses");
        let error = supervisor.run(&BTreeMap::new(), 10_000).unwrap_err().to_string();
        assert!(error.contains("pending events"), "the queue bound is named: {error}");
    }

    #[test]
    fn run_trigger_applies_setprop_in_textual_order_for_later_services() {
        let text = concat!(
            "service reader /system/bin/reader\n",
            "on early\n\tsetprop ro.demo yes\n",
            "on boot\n\tsetprop sys.ready 1\n\tstart reader\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("reader".to_string(), property_reader_elf());
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let early = supervisor
            .run_trigger_with_properties("early", &programs, 10_000, &mut binder, &mut properties)
            .expect("the early action runs");
        assert!(early.started().is_empty());
        assert_eq!(Some("yes"), properties.get("ro.demo"));
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the boot action runs");
        assert_eq!(1, report.started().len());
        assert_eq!(0, report.started()[0].exit());
        assert_eq!(b"ro.demo=yes\nsys.ready=1\n", report.started()[0].stdout());
        assert_eq!(Some("1"), properties.get("sys.ready"));
        let fresh = supervisor.run(&programs, 10_000).expect("a fresh run still runs");
        assert_eq!(b"sys.ready=1\n", fresh.started()[0].stdout());
        let ordered = Supervisor::parse("service reader /system/bin/reader\non boot\n\tstart reader\n\tsetprop after.value 1\n")
            .expect("the ordered subset parses");
        let mut seeded = PropertyStore::new();
        seeded.set("before.value", "1").expect("a legal seed property");
        let mut binder = BinderBroker::new();
        let report = ordered
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut seeded)
            .expect("the ordered action runs");
        assert_eq!(b"before.value=1\n", report.started()[0].stdout());
        assert_eq!(Some("1"), seeded.get("after.value"));
    }

    #[test]
    fn run_runs_boot_action_services_once_in_plan_order() {
        let text = concat!(
            "service late /bin/late\n\tclass core\n",
            "service skipped /bin/skipped\n\tclass core\n\tdisabled\n",
            "service explicit /bin/explicit\n\tclass core\n\tdisabled\n",
            "service plain /bin/plain\nservice extra /bin/extra\n",
            "on boot\n\tclass_start core\n\tstart explicit\n\tstart late\n\tclass_start default\n",
            "on boot\n\tstart extra\n",
        );
        let supervisor = Supervisor::parse(text).expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("late".to_string(), service_elf(b"OK!\n", 4));
        programs.insert("skipped".to_string(), service_elf(b"BAD\n", 9));
        programs.insert("explicit".to_string(), service_elf(b"OK!\n", 0));
        programs.insert("plain".to_string(), service_elf(b"OK!\n", 0));
        programs.insert("extra".to_string(), service_elf(b"OK!\n", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["late", "explicit", "plain", "extra"], names);
        assert_eq!(4, report.started()[0].exit());
        assert_eq!(0, report.started()[1].exit());
        assert_eq!(0, report.started()[2].exit());
        assert_eq!(0, report.started()[3].exit());
        assert_eq!(b"OK!\n", report.started()[0].stdout());
        assert!(report.started().iter().all(|service| service.steps() > 0));
        assert!(!report.all_succeeded(), "a non-zero exit is not a completed chain");
    }

    #[test]
    fn run_trigger_enable_starts_a_disabled_service_pending_from_class_start() {
        let supervisor = Supervisor::parse(concat!(
            "service hidden /bin/hidden\n\tclass core\n\tdisabled\n",
            "service worker /bin/worker\n\tclass core\n",
            "service tail /bin/tail\n",
            "on boot\n\tclass_start core\n\tenable hidden\n\tstart tail\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("hidden".to_string(), service_elf(b"HDN\n", 0));
        programs.insert("worker".to_string(), service_elf(b"WRK\n", 0));
        programs.insert("tail".to_string(), service_elf(b"TAI\n", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(
            vec!["worker", "hidden", "tail"],
            names,
            "enable starts the pending hidden service at the enable command, before tail"
        );
        assert!(report.all_succeeded());
    }

    #[test]
    fn run_trigger_enable_starts_a_pending_disabled_service_once_and_explicit_start_clears_it() {
        let repeated = Supervisor::parse(concat!(
            "service hidden /bin/hidden\n\tclass core\n\tdisabled\n",
            "on boot\n\tclass_start core\n\tclass_start core\n\tenable hidden\n\tclass_start core\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("hidden".to_string(), service_elf(b"HDN\n", 0));
        let report = repeated.run(&programs, 10_000).expect("the chain runs");
        assert_eq!(1, report.started().len(), "hidden starts once, at enable");
        assert_eq!("hidden", report.started()[0].name());

        let explicit = Supervisor::parse(concat!(
            "service hidden /bin/hidden\n\tclass core\n\tdisabled\n",
            "service worker /bin/worker\n\tclass core\n",
            "on boot\n\tclass_start core\n\tstart hidden\n\tenable hidden\n\tclass_start core\n",
        ))
        .expect("the subset parses");
        let mut explicit_programs = BTreeMap::new();
        explicit_programs.insert("hidden".to_string(), service_elf(b"HDN\n", 0));
        explicit_programs.insert("worker".to_string(), service_elf(b"WRK\n", 0));
        let report = explicit.run(&explicit_programs, 10_000).expect("the chain runs");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(
            vec!["worker", "hidden"],
            names,
            "explicit start clears the pending flag so enable does not start hidden again"
        );

        let plain = Supervisor::parse("service plain /bin/plain\non boot\n\tenable plain\n").expect("the subset parses");
        let mut plain_programs = BTreeMap::new();
        plain_programs.insert("plain".to_string(), service_elf(b"PLN\n", 0));
        let report = plain.run(&plain_programs, 10_000).expect("the chain runs");
        assert!(
            report.started().is_empty(),
            "enable without a pending class_start does not start a service"
        );
    }

    #[test]
    fn run_trigger_starts_a_multi_class_service_once_across_class_starts() {
        let supervisor = Supervisor::parse(concat!(
            "service multi /bin/multi\n\tclass core graphics\n",
            "service single /bin/single\n\tclass core\n",
            "on boot\n\tclass_start graphics\n\tclass_start core\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("multi".to_string(), service_elf(b"MLT\n", 0));
        programs.insert("single".to_string(), service_elf(b"SGL\n", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        let names: Vec<&str> = report.started().iter().map(ServiceReport::name).collect();
        assert_eq!(vec!["multi", "single"], names, "graphics starts multi and core starts single once");
        assert!(report.all_succeeded());
    }

    #[test]
    fn run_trigger_enable_persists_across_a_deferred_trigger() {
        let supervisor = Supervisor::parse(concat!(
            "service hidden /bin/hidden\n\tclass core\n\tdisabled\n",
            "on boot\n\tenable hidden\n\ttrigger late\n",
            "on late\n\tclass_start core\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("hidden".to_string(), service_elf(b"HDN\n", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        assert_eq!(1, report.started().len());
        assert_eq!("hidden", report.started()[0].name());
        assert!(report.all_succeeded());
    }

    #[test]
    fn run_reports_all_succeeded_only_for_a_non_empty_zero_exit_chain() {
        let empty = Supervisor::parse("on boot\n").expect("the subset parses");
        let report = empty.run(&BTreeMap::new(), 10_000).expect("the empty action runs");
        assert!(report.started().is_empty());
        assert!(!report.all_succeeded(), "an empty chain is not a completed boot");
        let one = Supervisor::parse("service only /bin/only\non boot\n\tstart only\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("only".to_string(), service_elf(b"OK!\n", 0));
        let report = one.run(&programs, 10_000).expect("the chain runs");
        assert!(report.all_succeeded());
    }

    #[test]
    fn run_fails_closed_without_a_boot_action_and_runs_other_triggers_on_request() {
        let supervisor = Supervisor::parse("service first /bin/first\non early\n\tstart first\n").expect("the subset parses");
        let error = supervisor.run(&BTreeMap::new(), 10_000).unwrap_err().to_string();
        assert!(error.contains("on boot"), "the missing boot action is named: {error}");
        let mut programs = BTreeMap::new();
        programs.insert("first".to_string(), service_elf(b"OK!\n", 0));
        let mut binder = BinderBroker::new();
        let report = supervisor
            .run_trigger("early", &programs, 10_000, &mut binder)
            .expect("the early action runs");
        assert_eq!(1, report.started().len());
        assert_eq!("first", report.started()[0].name());
        assert!(report.all_succeeded());
        let error = supervisor
            .run_trigger("late", &programs, 10_000, &mut binder)
            .unwrap_err()
            .to_string();
        assert!(error.contains("on late"), "the unknown trigger is named: {error}");
    }

    #[test]
    fn run_fails_closed_on_a_missing_program_before_starting_anything_later() {
        let supervisor = Supervisor::parse("service first /bin/first\nservice second /bin/second\non boot\n\tclass_start default\n")
            .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("second".to_string(), service_elf(b"OK!\n", 0));
        let error = supervisor.run(&programs, 10_000).unwrap_err().to_string();
        assert!(error.contains("first"), "the missing program is named: {error}");
    }

    #[test]
    fn run_shares_the_binder_broker_across_services() {
        let supervisor = Supervisor::parse(
            "service servicemanager /system/bin/servicemanager\nservice native /system/bin/native\non boot\n\tclass_start default\n",
        )
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("servicemanager".to_string(), binder_service_elf(10, "servicemanager", true));
        programs.insert("native".to_string(), binder_service_elf(20, "servicemanager", false));
        let mut binder = BinderBroker::new();
        let report = supervisor.run_with_binder(&programs, 10_000, &mut binder).expect("the chain runs");
        assert_eq!(1, report.started()[0].exit(), "registration returns handle 1");
        assert_eq!(
            1,
            report.started()[1].exit(),
            "lookup resolves the name the previous service registered"
        );
        assert_eq!(Some(1), binder.lookup(30, "servicemanager").unwrap());
    }

    #[test]
    fn lookup_without_registration_is_enoent_in_a_fresh_chain() {
        let supervisor = Supervisor::parse("service native /system/bin/native\non boot\n\tstart native\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("native".to_string(), binder_service_elf(20, "servicemanager", false));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        assert_eq!(-2, report.started()[0].exit(), "an unregistered binder name is ENOENT");
    }

    #[test]
    fn run_trigger_shares_one_framebuffer_across_the_service_chain() {
        let supervisor = Supervisor::parse(concat!(
            "service surfaceflinger /system/bin/surfaceflinger\n",
            "service launcher /system/bin/launcher\n",
            "on boot\n\tstart surfaceflinger\n\tstart launcher\n",
        ))
        .expect("the subset parses");
        let pixels = [0x12u8, 0x34, 0x56, 0x78];
        let mut programs = BTreeMap::new();
        programs.insert("surfaceflinger".to_string(), framebuffer_writer_elf(&pixels));
        programs.insert("launcher".to_string(), framebuffer_reader_elf());
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let mut framebuffer = FrameBuffer::new(2, 1, PixelFormat::Rgb565).expect("a 2x1 RGB565 framebuffer is in bounds");
        let report = supervisor
            .run_trigger_with_framebuffer("boot", &programs, 10_000, &mut binder, &mut properties, &mut framebuffer)
            .expect("the chain runs");
        assert!(report.all_succeeded());
        assert_eq!(2, report.started().len());
        assert_eq!("surfaceflinger", report.started()[0].name());
        assert_eq!("launcher", report.started()[1].name());
        assert_eq!(
            pixels.as_slice(),
            framebuffer.bytes(),
            "the writer's pixels landed in the shared framebuffer"
        );
        assert_eq!(
            pixels.as_slice(),
            report.started()[1].stdout(),
            "the launcher read the framebuffer back"
        );
    }

    #[test]
    fn run_trigger_orchestrates_the_e7_boot_chain() {
        let supervisor = Supervisor::parse(concat!(
            "service servicemanager /system/bin/servicemanager\n",
            "service surfaceflinger /system/bin/surfaceflinger\n",
            "service system_server /system/bin/system_server\n",
            "service launcher /system/bin/launcher\n",
            "on boot\n",
            "\tstart servicemanager\n",
            "\tstart surfaceflinger\n",
            "\tsetprop ro.boot.ready 1\n",
            "on property:ro.boot.ready=1\n",
            "\tstart system_server\n",
            "\tsetprop sys.boot_completed 1\n",
            "on property:sys.boot_completed=1\n",
            "\tstart launcher\n",
        ))
        .expect("the subset parses");
        let pixels = [0x12u8, 0x34, 0x56, 0x78];
        let mut programs = BTreeMap::new();
        programs.insert("servicemanager".to_string(), binder_service_elf(10, "servicemanager", true));
        programs.insert("surfaceflinger".to_string(), framebuffer_writer_elf(&pixels));
        programs.insert("system_server".to_string(), service_elf(b"OK!!", 0));
        programs.insert("launcher".to_string(), property_reader_elf());
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let mut framebuffer = FrameBuffer::new(2, 1, PixelFormat::Rgb565).expect("a 2x1 RGB565 framebuffer is in bounds");
        let report = supervisor
            .run_trigger_with_framebuffer("boot", &programs, 10_000, &mut binder, &mut properties, &mut framebuffer)
            .expect("the chain runs");
        assert_eq!(4, report.started().len());
        assert_eq!("servicemanager", report.started()[0].name());
        assert_eq!("surfaceflinger", report.started()[1].name());
        assert_eq!("system_server", report.started()[2].name());
        assert_eq!("launcher", report.started()[3].name());
        // servicemanager registers its binder name, so its exit code is the returned handle, not zero.
        assert_eq!(1, report.started()[0].exit());
        assert_eq!(0, report.started()[1].exit());
        assert_eq!(0, report.started()[2].exit());
        assert_eq!(0, report.started()[3].exit());
        assert_eq!(Some(1), binder.lookup(30, "servicemanager").unwrap());
        assert_eq!(pixels.as_slice(), framebuffer.bytes());
        let boot_completed = b"ro.boot.ready=1\nsys.boot_completed=1\n";
        assert_eq!(&boot_completed[..], report.started()[3].stdout());
    }

    #[test]
    fn run_trigger_applies_a_guest_property_set_and_fires_its_trigger() {
        let supervisor = Supervisor::parse(concat!(
            "service setter /system/bin/setter\n",
            "service witness /system/bin/witness\n",
            "on boot\n",
            "\tstart setter\n",
            "on property:demo.guest=1\n",
            "\tstart witness\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("setter".to_string(), property_setter_elf("demo.guest", "1"));
        programs.insert("witness".to_string(), service_elf(b"OK!!", 0));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(2, report.started().len());
        assert_eq!("setter", report.started()[0].name());
        assert_eq!("witness", report.started()[1].name());
        assert_eq!(Some("1"), properties.get("demo.guest"), "the guest set reached the caller's store");
    }

    #[test]
    fn run_trigger_reads_a_property_through_the_guest_property_get() {
        let supervisor = Supervisor::parse(concat!(
            "service reader /system/bin/reader\n",
            "on boot\n",
            "\tsetprop demo.answer 42\n",
            "\tstart reader\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("reader".to_string(), property_getter_elf("demo.answer"));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(1, report.started().len());
        assert_eq!(0, report.started()[0].exit());
        assert_eq!(b"42", report.started()[0].stdout());
        assert_eq!(Some("42"), properties.get("demo.answer"), "PROP_GET does not mutate the store");
    }

    #[test]
    fn run_trigger_reads_a_drained_guest_property_set_through_property_get() {
        let supervisor = Supervisor::parse(concat!(
            "service setter /system/bin/setter\n",
            "service reader /system/bin/reader\n",
            "on boot\n",
            "\tstart setter\n",
            "\tstart reader\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("setter".to_string(), property_setter_elf("demo.guest", "yes"));
        programs.insert("reader".to_string(), property_getter_elf("demo.guest"));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(2, report.started().len());
        assert_eq!(0, report.started()[0].exit());
        assert_eq!(0, report.started()[1].exit());
        assert_eq!(b"yes", report.started()[1].stdout());
        assert_eq!(Some("yes"), properties.get("demo.guest"));
    }

    #[test]
    fn run_trigger_rejects_a_guest_set_of_an_existing_read_only_property() {
        let supervisor = Supervisor::parse(concat!(
            "service setter /system/bin/setter\n",
            "on boot\n",
            "\tsetprop ro.fixed yes\n",
            "\tstart setter\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("setter".to_string(), property_setter_elf("ro.fixed", "no"));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(-13, report.started()[0].exit(), "overwriting a set ro.* property is EACCES");
        assert_eq!(Some("yes"), properties.get("ro.fixed"), "the read-only value is unchanged");
    }

    #[test]
    fn run_trigger_rejects_an_invalid_guest_property_name() {
        let supervisor = Supervisor::parse("service setter /system/bin/setter\non boot\n\tstart setter\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("setter".to_string(), property_setter_elf("bad!name", "1"));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(-22, report.started()[0].exit(), "an illegal property name is EINVAL");
        assert!(properties.is_empty(), "nothing was stored");
    }

    #[test]
    fn run_trigger_rejects_an_unsupported_guest_property() {
        let supervisor = Supervisor::parse("service setter /system/bin/setter\non boot\n\tstart setter\n").expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("setter".to_string(), property_setter_elf("persist.demo", "1"));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(
            -95,
            report.started()[0].exit(),
            "a persist.* set is EOPNOTSUPP on this bounded surface"
        );
        assert!(properties.is_empty());
    }

    #[test]
    fn run_trigger_starts_a_service_on_a_guest_ctl_start_control_message() {
        let supervisor = Supervisor::parse(concat!(
            "service controller /system/bin/controller\n",
            "service worker /system/bin/worker\n",
            "on boot\n",
            "\tstart controller\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("controller".to_string(), property_setter_elf("ctl.start", "worker"));
        programs.insert("worker".to_string(), service_elf(b"work", 0));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(2, report.started().len());
        assert_eq!("controller", report.started()[0].name());
        assert_eq!(0, report.started()[0].exit());
        assert_eq!("worker", report.started()[1].name());
        assert_eq!(b"work", report.started()[1].stdout());
        assert!(properties.is_empty(), "ctl.start is a control message, not a stored property");
    }

    #[test]
    fn run_trigger_applies_guest_ctl_start_once_and_rejects_unknown_services() {
        let supervisor = Supervisor::parse(concat!(
            "service controller /system/bin/controller\n",
            "service worker /system/bin/worker\n",
            "on boot\n",
            "\tstart controller\n",
            "\tstart worker\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("controller".to_string(), property_setter_elf("ctl.start", "worker"));
        programs.insert("worker".to_string(), service_elf(b"work", 0));
        let report = supervisor.run(&programs, 10_000).expect("the chain runs");
        assert_eq!(2, report.started().len(), "an already planned worker is not started twice");
        assert_eq!("controller", report.started()[0].name());
        assert_eq!("worker", report.started()[1].name());
        assert_eq!(b"work", report.started()[1].stdout());

        let ghost = Supervisor::parse(concat!(
            "service controller /system/bin/controller\n",
            "on boot\n",
            "\tstart controller\n",
        ))
        .expect("the subset parses");
        let mut ghost_programs = BTreeMap::new();
        ghost_programs.insert("controller".to_string(), property_setter_elf("ctl.start", "ghost"));
        let error = ghost
            .run(&ghost_programs, 10_000)
            .expect_err("an unknown ctl.start service fails closed")
            .to_string();
        assert!(
            error.contains("service `controller` ctl.start names unknown service `ghost`"),
            "{error}"
        );
    }

    #[test]
    fn run_trigger_refuses_unsupported_special_guest_properties() {
        for name in [
            "ctl.stop",
            "ctl.restart",
            "sys.powerctl",
            "selinux.restorecon_recursive",
            "next_boot.demo",
        ] {
            let supervisor = Supervisor::parse("service setter /system/bin/setter\non boot\n\tstart setter\n").expect("the subset parses");
            let mut programs = BTreeMap::new();
            programs.insert("setter".to_string(), property_setter_elf(name, "worker"));
            let mut binder = BinderBroker::new();
            let mut properties = PropertyStore::new();
            let report = supervisor
                .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
                .expect("the chain runs");
            assert_eq!(-95, report.started()[0].exit(), "{name} is EOPNOTSUPP");
            assert!(properties.is_empty(), "{name} is not stored");
        }
    }

    #[test]
    fn run_trigger_chains_a_guest_boot_completed_set_to_a_launcher_read() {
        let supervisor = Supervisor::parse(concat!(
            "service system_server /system/bin/system_server\n",
            "service launcher /system/bin/launcher\n",
            "on boot\n",
            "\tstart system_server\n",
            "on property:sys.boot_completed=1\n",
            "\tstart launcher\n",
        ))
        .expect("the subset parses");
        let mut programs = BTreeMap::new();
        programs.insert("system_server".to_string(), property_setter_elf("sys.boot_completed", "1"));
        programs.insert("launcher".to_string(), property_reader_elf());
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(2, report.started().len());
        assert_eq!("system_server", report.started()[0].name());
        assert_eq!("launcher", report.started()[1].name());
        assert_eq!(Some("1"), properties.get("sys.boot_completed"), "the guest set propagated");
        assert_eq!(b"sys.boot_completed=1\n", report.started()[1].stdout(), "the launcher read it back");
    }

    #[test]
    fn run_trigger_paints_the_launcher_frame_after_a_guest_sets_boot_completed() {
        let supervisor = Supervisor::parse(concat!(
            "service system_server /system/bin/system_server\n",
            "service launcher /system/bin/launcher\n",
            "on boot\n",
            "\tstart system_server\n",
            "on property:sys.boot_completed=1\n",
            "\tstart launcher\n",
        ))
        .expect("the subset parses");
        let pixels = [0xABu8, 0xCD, 0xEF, 0x01];
        let mut programs = BTreeMap::new();
        programs.insert("system_server".to_string(), property_setter_elf("sys.boot_completed", "1"));
        programs.insert("launcher".to_string(), property_reader_framebuffer_writer_elf(&pixels));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let mut framebuffer = FrameBuffer::new(2, 1, PixelFormat::Rgb565).expect("a 2x1 RGB565 framebuffer is in bounds");
        let report = supervisor
            .run_trigger_with_framebuffer("boot", &programs, 10_000, &mut binder, &mut properties, &mut framebuffer)
            .expect("the chain runs");
        assert_eq!(2, report.started().len());
        assert_eq!("system_server", report.started()[0].name());
        assert_eq!("launcher", report.started()[1].name());
        assert_eq!(0, report.started()[0].exit());
        assert_eq!(0, report.started()[1].exit());
        assert_eq!(Some("1"), properties.get("sys.boot_completed"), "the guest set propagated");
        assert_eq!(
            b"sys.boot_completed=1\n",
            report.started()[1].stdout(),
            "the launcher read the boot-completed property back"
        );
        assert_eq!(
            pixels.as_slice(),
            framebuffer.bytes(),
            "the launcher painted its frame onto the shared display"
        );
    }

    #[test]
    fn run_trigger_answers_a_launcher_package_query_through_the_binder_broker() {
        let supervisor = Supervisor::parse(concat!(
            "service system_server /system/bin/system_server\n",
            "service package_client /system/bin/package_client\n",
            "service package_manager /system/bin/package_manager\n",
            "service launcher /system/bin/launcher\n",
            "on boot\n",
            "\tstart system_server\n",
            "\tstart package_client\n",
            "\tstart package_manager\n",
            "\tstart launcher\n",
        ))
        .expect("the subset parses");
        let query = "com.android.launcher";
        let answer = "com.android.launcher/.Launcher";
        let mut programs = BTreeMap::new();
        programs.insert("system_server".to_string(), binder_service_elf(11, "package", true));
        programs.insert("package_client".to_string(), binder_lookup_transact_elf(20, "package", 1, query));
        programs.insert("package_manager".to_string(), binder_package_manager_elf(11, answer));
        programs.insert("launcher".to_string(), binder_reply_reader_elf(20));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let report = supervisor
            .run_trigger_with_properties("boot", &programs, 10_000, &mut binder, &mut properties)
            .expect("the chain runs");
        assert_eq!(4, report.started().len());
        assert_eq!("system_server", report.started()[0].name());
        assert_eq!("package_client", report.started()[1].name());
        assert_eq!("package_manager", report.started()[2].name());
        assert_eq!("launcher", report.started()[3].name());
        assert_eq!(
            1,
            report.started()[0].exit(),
            "system_server registers the package service as handle 1"
        );
        assert_eq!(1, report.started()[1].exit(), "the client's query is queued as transaction 1");
        assert_eq!(
            0,
            report.started()[2].exit(),
            "the package manager drains the queued query and replies to it"
        );
        assert_eq!(0, report.started()[3].exit());
        assert_eq!(
            Some(1),
            binder.lookup(30, "package").expect("the broker answers"),
            "the package service outlives its registration run"
        );
        assert_eq!(
            answer.as_bytes(),
            report.started()[3].stdout(),
            "the launcher reads the package manager's answer"
        );
    }

    #[test]
    fn run_trigger_chains_boot_completed_package_answer_and_launcher_display() {
        let supervisor = Supervisor::parse(concat!(
            "service servicemanager /system/bin/servicemanager\n",
            "service surfaceflinger /system/bin/surfaceflinger\n",
            "service system_server /system/bin/system_server\n",
            "service package_client /system/bin/package_client\n",
            "service package_manager /system/bin/package_manager\n",
            "service launcher /system/bin/launcher\n",
            "on boot\n",
            "\tstart servicemanager\n",
            "\tstart surfaceflinger\n",
            "\tstart system_server\n",
            "on property:sys.boot_completed=1\n",
            "\tstart package_client\n",
            "\tstart package_manager\n",
            "\tstart launcher\n",
        ))
        .expect("the subset parses");
        let boot_pixels = [0x00u8, 0x11, 0x22, 0x33];
        let launcher_pixels = [0xABu8, 0xCD, 0xEF, 0x01];
        let query = "com.android.launcher";
        let answer = "com.android.launcher/.Launcher";
        let mut programs = BTreeMap::new();
        programs.insert("servicemanager".to_string(), binder_service_elf(10, "servicemanager", true));
        programs.insert("surfaceflinger".to_string(), framebuffer_writer_elf(&boot_pixels));
        programs.insert(
            "system_server".to_string(),
            system_server_boot_elf(11, "package", "sys.boot_completed", "1"),
        );
        programs.insert("package_client".to_string(), binder_lookup_transact_elf(20, "package", 1, query));
        programs.insert("package_manager".to_string(), binder_package_manager_elf(11, answer));
        programs.insert("launcher".to_string(), launcher_display_elf(&launcher_pixels));
        let mut binder = BinderBroker::new();
        let mut properties = PropertyStore::new();
        let mut framebuffer = FrameBuffer::new(2, 1, PixelFormat::Rgb565).expect("a 2x1 RGB565 framebuffer is in bounds");
        let report = supervisor
            .run_trigger_with_framebuffer("boot", &programs, 10_000, &mut binder, &mut properties, &mut framebuffer)
            .expect("the chain runs");
        assert_eq!(6, report.started().len());
        assert_eq!("servicemanager", report.started()[0].name());
        assert_eq!("surfaceflinger", report.started()[1].name());
        assert_eq!("system_server", report.started()[2].name());
        assert_eq!("package_client", report.started()[3].name());
        assert_eq!("package_manager", report.started()[4].name());
        assert_eq!("launcher", report.started()[5].name());
        assert_eq!(1, report.started()[0].exit(), "servicemanager registered handle 1");
        assert_eq!(0, report.started()[1].exit());
        assert_eq!(
            0,
            report.started()[2].exit(),
            "system_server registered the package service and set boot_completed"
        );
        assert_eq!(1, report.started()[3].exit(), "the launcher's query is transaction 1");
        assert_eq!(0, report.started()[4].exit(), "the package manager answered the query");
        assert_eq!(0, report.started()[5].exit());
        assert_eq!(Some(1), binder.lookup(30, "servicemanager").expect("the broker answers"));
        assert_eq!(Some(2), binder.lookup(30, "package").expect("the broker answers"));
        assert_eq!(Some("1"), properties.get("sys.boot_completed"));
        assert_eq!(
            launcher_pixels.as_slice(),
            framebuffer.bytes(),
            "the launcher frame replaced the boot frame"
        );
        let mut expected = Vec::new();
        expected.extend_from_slice(answer.as_bytes());
        expected.extend_from_slice(b"sys.boot_completed=1\n");
        assert_eq!(
            expected.as_slice(),
            report.started()[5].stdout(),
            "the launcher read the package answer and the boot-completed property"
        );
    }
}
