/* Test-only entry points into the metrics registry. Product code never calls these. */
#ifndef SUBSCALE_METRICS_TESTING_H
#define SUBSCALE_METRICS_TESTING_H

/* Zero every counter and empty the upload registry, as a fresh process starts. The logtail
 * delta encoder keeps its own state, which this leaves alone. */
void metrics_test_reset(void);
#endif
