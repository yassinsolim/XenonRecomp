#pragma once

#include <cstdio>
#include <vector>

struct Test
{
    const char* name;
    void (*function)();
};

inline std::vector<Test>& GetTests()
{
    static std::vector<Test> tests;
    return tests;
}

struct TestRegistration
{
    TestRegistration(const char* name, void (*function)())
    {
        GetTests().push_back({ name, function });
    }
};

inline int g_failureCount = 0;

#define TEST(name) \
    static void name(); \
    static TestRegistration name##_registration(#name, name); \
    static void name()

#define CHECK(condition) \
    do \
    { \
        if (!(condition)) \
        { \
            printf("%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #condition); \
            ++g_failureCount; \
        } \
    } while (0)
