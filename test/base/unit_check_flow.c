/* A successful CHECK establishes the condition for code that follows it. */
#include "../support/check.h"

static int positive(const int *value)
{
    int result;
    CHECK(value && (result = *value) > 0);
    return result;
}

int main(void)
{
    int calls = 0;
    CHECK(positive(&(int){++calls}) == 1);
    CHECK(calls == 1);
    return 0;
}
