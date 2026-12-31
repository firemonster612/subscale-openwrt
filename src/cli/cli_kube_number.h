/* Numeric spelling after the sigs.k8s.io/yaml JSON round trip. */
#ifndef SUBSCALE_CLI_KUBE_NUMBER_H
#define SUBSCALE_CLI_KUBE_NUMBER_H
#include <stddef.h>

enum {
    KUBE_NUMBER_CAP = 48
};
double cli_kube_number_parse(const char *text);
int cli_kube_number_key(char out[KUBE_NUMBER_CAP], double number);
int cli_kube_number_value(char out[KUBE_NUMBER_CAP], double number);
#endif
