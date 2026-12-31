#include "test.h"
#include <cstdlib>
#include <cstring>

// Runs every test, or only the one passed as an argument. --list prints the names.
int main(int argc, char** argv)
{
    const char* filter = argc > 1 ? argv[1] : nullptr;
    if (filter != nullptr && strcmp(filter, "--list") == 0)
    {
        for (const auto& test : GetTests())
        {
            printf("%s\n", test.name);
        }

        return EXIT_SUCCESS;
    }

    int runCount = 0;
    int failedCount = 0;
    for (const auto& test : GetTests())
    {
        if (filter != nullptr && strcmp(filter, test.name) != 0)
        {
            continue;
        }

        const int previousFailureCount = g_failureCount;
        test.function();
        ++runCount;

        if (g_failureCount != previousFailureCount)
        {
            printf("FAILED %s\n", test.name);
            ++failedCount;
        }
    }

    printf("%d tests, %d failed\n", runCount, failedCount);
    return runCount != 0 && failedCount == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
