//! Multi-word search over machine profiles, ported from AEmulator Plus' `LibrarySearch`.
//!
//! Every word must appear somewhere in the machine's labels (name, Android version, API, build id, skin, brand,
//! model), so `miui 4.4` finds the MIUI KitKat machines and `api 19` everything on KitKat. Case-insensitive, order
//! preserved, no scoring surprises.

use crate::image::ImageSummary;

/// The query as lowercase words; an empty vector means "no filter".
pub fn words(query: &str) -> Vec<String> {
    query.split_whitespace().map(|w| w.to_lowercase()).collect()
}

/// All searchable labels of one machine, lowercase, in a stable order.
pub fn haystack(image: &ImageSummary) -> String {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        image.name,
        image.release,
        image.display_version(),
        image.skin,
        image.model,
        image.build_id,
        image.brand
    )
    .to_lowercase()
}

/// True when every word appears in at least one of the machine's labels.
pub fn matches(image: &ImageSummary, words: &[String]) -> bool {
    if words.is_empty() {
        return true;
    }
    let text = haystack(image);
    words.iter().all(|w| text.contains(w))
}

/// The matching machines, in the order they came in. A blank query returns the input unchanged.
pub fn filter(images: &[ImageSummary], words: &[String]) -> Vec<ImageSummary> {
    if words.is_empty() {
        return images.to_vec();
    }
    images.iter().filter(|img| matches(img, words)).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(name: &str) -> ImageSummary {
        ImageSummary {
            id: name.into(),
            name: name.into(),
            release: "4.4.4".into(),
            api: 19,
            brand: "Xiaomi".into(),
            model: "MI 2".into(),
            skin: "MIUI 5".into(),
            build_id: "KOT49H".into(),
            size_bytes: 0,
            last_boot_ms: 0,
            boot_stages: String::new(),
            base_id: String::new(),
        }
    }

    #[test]
    fn words_are_lowercase_and_blank_free() {
        assert!(words("   ").is_empty());
        assert_eq!(vec!["miui", "4.4"], words("  MIUI   4.4 "));
        assert_eq!(vec!["a", "b", "c"], words("a\tb\nc"));
    }

    #[test]
    fn every_label_is_searchable() {
        let img = machine("Xiaomi MI 2");
        for query in ["xiaomi", "4.4", "api 19", "mi 2", "miui", "kot49h", "android 4.4.4"] {
            assert!(matches(&img, &words(query)), "query {query}");
        }
        assert!(!matches(&img, &words("nexus")));
    }

    #[test]
    fn every_word_must_match() {
        let img = machine("MIUI KitKat");
        assert!(matches(&img, &words("miui 4.4")));
        assert!(!matches(&img, &words("miui 5.0")));
        assert!(matches(&img, &words("")));
    }

    #[test]
    fn filter_keeps_order_and_drops_misses() {
        let a = machine("A");
        let mut b = machine("B");
        b.skin = "AOSP".into();
        let images = vec![a.clone(), b.clone()];
        assert_eq!(images, filter(&images, &words("")));
        assert_eq!(vec![b], filter(&images, &words("aosp")));
        assert!(filter(&images, &words("gingerbread")).is_empty());
    }
}
