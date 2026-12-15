// Built statically by CI against AArch64 musl. E4 milestone: two pthreads sharing a mutex-protected counter,
// joined by the main thread. Cooperative scheduling with a per-thread TLS block and futex join must be deterministic.

#include <pthread.h>
#include <stdio.h>

static int counter;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void *worker(void *argument) {
    int id = (int)(long)argument;
    for (int index = 0; index < 50; index++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
    }
    return (void *)(long)(id + 1);
}

int main(void) {
    pthread_t first;
    pthread_t second;
    void *first_result = 0;
    void *second_result = 0;
    if (pthread_create(&first, 0, worker, (void *)0) != 0) {
        return 1;
    }
    if (pthread_create(&second, 0, worker, (void *)1) != 0) {
        return 2;
    }
    if (pthread_join(first, &first_result) != 0 || pthread_join(second, &second_result) != 0) {
        return 3;
    }
    printf("threads ok %d %ld\n", counter, (long)first_result + (long)second_result);
    return 0;
}
