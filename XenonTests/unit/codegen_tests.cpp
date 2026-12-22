#include "codegen_cases.h"
#include "codegen_context.h"
#include "test.h"

#define X(name, ...) PPC_EXTERN_FUNC(name);
CODEGEN_CASES(X)
#undef X

static void Run(PPCFunc* function, PPCContext& ctx)
{
    alignas(0x20) static uint8_t memory[0x20];
    ctx.fpscr.loadFromHost();
    function(ctx, memory);
}

static PPCContext MakeContext(uint64_t r3, uint64_t r4, uint64_t r5)
{
    PPCContext ctx{};
    ctx.r3.u64 = r3;
    ctx.r4.u64 = r4;
    ctx.r5.u64 = r5;
    return ctx;
}

static PPCContext Run(PPCFunc* function, uint64_t r3, uint64_t r4, uint64_t r5)
{
    PPCContext ctx = MakeContext(r3, r4, r5);
    Run(function, ctx);
    return ctx;
}

// CR0 has to be the result compared to zero as a signed 32-bit integer
static void CheckRecordForm(PPCFunc* function, uint64_t r3, uint64_t r4, uint64_t r5, uint64_t result)
{
    PPCContext ctx = MakeContext(r3, r4, r5);

    // Start with a CR0 no result can have to notice if it isn't written.
    ctx.cr0.lt = 1;
    ctx.cr0.gt = 1;
    ctx.cr0.eq = 1;
    ctx.xer.so = 1;
    Run(function, ctx);

    CHECK(ctx.r3.u64 == result);
    CHECK(ctx.cr0.lt == (int32_t(result) < 0));
    CHECK(ctx.cr0.gt == (int32_t(result) > 0));
    CHECK(ctx.cr0.eq == (int32_t(result) == 0));
    CHECK(ctx.cr0.so == 1);
}

TEST(RecordFormLogical)
{
    CheckRecordForm(nand_rc, 0, ~0ull, ~0ull, 0);
    CheckRecordForm(nand_rc, 0, 0, 0, ~0ull);
    CheckRecordForm(nor_rc, 0, ~0ull, 0, 0);
    CheckRecordForm(nor_rc, 0, 0, 0, ~0ull);
    CheckRecordForm(orc_rc, 0, 0, ~0ull, 0);
    CheckRecordForm(orc_rc, 0, 1, ~0ull, 1);
    CheckRecordForm(cntlzw_rc, 0, 0x80000000, 0, 0);
    CheckRecordForm(cntlzw_rc, 0, 1, 0, 31);
    CheckRecordForm(cntlzd_rc, 0, 1ull << 63, 0, 0);
    CheckRecordForm(cntlzd_rc, 0, 1, 0, 63);
}

TEST(RecordFormArithmetic)
{
    CheckRecordForm(mulld_rc, 0, 3, uint64_t(-2), uint64_t(-6));
    CheckRecordForm(mulld_rc, 0, 3, 0, 0);
    CheckRecordForm(divd_rc, 0, uint64_t(-6), 2, uint64_t(-3));
    CheckRecordForm(divd_rc, 0, 1, 2, 0);

    // The upper half of the result is undefined.
    auto ctx = Run(mulhw_rc, 0, 0x40000000, uint32_t(-4));
    CHECK(ctx.r3.s32 == -1);
    CHECK(ctx.cr0.lt && !ctx.cr0.gt && !ctx.cr0.eq);
}

TEST(RecordFormShiftAndRotate)
{
    CheckRecordForm(clrldi_rc, 0, 0xFFFFFFFF00000000, 0, 0);
    CheckRecordForm(clrldi_rc, 0, 0x80000000, 0, 0x80000000);
    CheckRecordForm(rldicl_rc, 0, 0x0000000000FFFF00, 0, 0x0000000000FF0000);
    CheckRecordForm(rldicr_rc, 0, 0x0012345678000000, 0, 0x1234567800000000);
    CheckRecordForm(rldimi_rc, 0xFFFFFFFF000000FF, 0x0000000000001234, 0, 0xFFFFFFFF001234FF);
    CheckRecordForm(rlwimi_rc, 0x80000000, 0x1234, 0, 0x80001234);
    CheckRecordForm(rotlw_rc, 0, 0x40000000, 1, 0x80000000);
    CheckRecordForm(rotldi_rc, 0, 0x0100000000000000, 0, 1);
    CheckRecordForm(sld_rc, 0, 1, 31, 0x80000000);
    CheckRecordForm(sld_rc, 0, 1, 64, 0);
    CheckRecordForm(srd_rc, 0, 1ull << 63, 32, 0x80000000);
    CheckRecordForm(srad_rc, 0, 1ull << 63, 63, ~0ull);
    CheckRecordForm(sradi_rc, 0, 0x10, 0, 1);
}

// Undefined on PPC, but it must not raise an exception as it does on x86.
TEST(DivideOverflow)
{
    const uint64_t intMin = 0x80000000;
    const uint64_t longMin = 1ull << 63;

    CHECK(Run(divw, 0, 5, 0).r3.u32 == 0);
    CHECK(Run(divw, 0, intMin, uint32_t(-1)).r3.u32 == intMin);
    CHECK(Run(divwu, 0, 5, 0).r3.u32 == 0);
    CHECK(Run(divd, 0, 5, 0).r3.u64 == 0);
    CHECK(Run(divd, 0, longMin, uint64_t(-1)).r3.u64 == longMin);
    CHECK(Run(divdu, 0, 5, 0).r3.u64 == 0);

    CHECK(Run(divw, 0, uint32_t(-7), 2).r3.s32 == -3);
    CHECK(Run(divwu, 0, uint32_t(-7), 2).r3.u32 == 0x7FFFFFFC);
    CHECK(Run(divd, 0, uint64_t(-7), 2).r3.s64 == -3);
    CHECK(Run(divdu, 0, uint64_t(-7), 2).r3.u64 == 0x7FFFFFFFFFFFFFFC);
}

// CA is set if the source is negative and any bits set to one are shifted out.
TEST(ShiftRightAlgebraicCarry)
{
    auto ctx = Run(sraw, 0, 0x80000000, 32);
    CHECK(ctx.r3.u64 == ~0ull);
    CHECK(ctx.xer.ca == 1);

    ctx = Run(sraw, 0, 0x80000000, 31);
    CHECK(ctx.r3.u64 == ~0ull);
    CHECK(ctx.xer.ca == 0);

    ctx = Run(sraw, 0, 0x7FFFFFFF, 32);
    CHECK(ctx.r3.u64 == 0);
    CHECK(ctx.xer.ca == 0);

    ctx = Run(srad, 0, 1ull << 63, 64);
    CHECK(ctx.r3.u64 == ~0ull);
    CHECK(ctx.xer.ca == 1);

    ctx = Run(srad, 0, 1ull << 63, 63);
    CHECK(ctx.r3.u64 == ~0ull);
    CHECK(ctx.xer.ca == 0);
}

// The source is replicated in the upper half, which a mask that wraps around selects entirely.
TEST(RotateInsertWrappedMask)
{
    CHECK(Run(rlwimi_wrapped, 0x1111111122222222, 0x00000000ABCDEF98, 0).r3.u64 == 0xABCDEF98A2222228);
}

TEST(ConvertToInteger64Saturation)
{
    for (auto* function : { fctid, fctidz })
    {
        PPCContext ctx{};
        ctx.f2.f64 = 9223372036854775808.0;
        Run(function, ctx);
        CHECK(ctx.f1.s64 == LLONG_MAX);

        ctx.f2.f64 = -9223372036854775808.0;
        Run(function, ctx);
        CHECK(ctx.f1.s64 == LLONG_MIN);

        ctx.f2.f64 = 9223372036854774784.0;
        Run(function, ctx);
        CHECK(ctx.f1.s64 == 9223372036854774784);
    }
}

TEST(MoveFromOneConditionRegisterField)
{
    PPCContext ctx{};
    ctx.cr0.lt = 1;
    ctx.cr6.eq = 1;

    Run(mfocrf_cr0, ctx);
    CHECK(ctx.r3.u64 == 0x80000000);

    Run(mfocrf_cr6, ctx);
    CHECK(ctx.r3.u64 == 0x20);
}

TEST(VectorCompareRecordForm)
{
    for (auto* function : { vcmpgtub_rc, vcmpgtuh_rc })
    {
        // All elements are greater
        PPCContext ctx{};
        for (auto& element : ctx.v4.u32)
        {
            element = 0x80808080;
        }
        Run(function, ctx);
        CHECK(ctx.v3.u64[0] == ~0ull && ctx.v3.u64[1] == ~0ull);
        CHECK(ctx.cr6.lt && !ctx.cr6.eq);

        // One of them is not
        ctx.v4.u32[0] = 0;
        Run(function, ctx);
        CHECK(!ctx.cr6.lt && !ctx.cr6.eq);

        // None of them are
        ctx.v4 = {};
        Run(function, ctx);
        CHECK(ctx.v3.u64[0] == 0 && ctx.v3.u64[1] == 0);
        CHECK(!ctx.cr6.lt && ctx.cr6.eq);
    }
}

TEST(PackFloat16WithSameRegister)
{
    PPCContext ctx{};
    ctx.v3.f32[0] = 1.0f;
    ctx.v3.f32[1] = -2.0f;
    ctx.v3.f32[2] = 0.5f;
    ctx.v3.f32[3] = 3.0f;
    Run(vpkd3d128_same_register, ctx);

    // Only the 64 bits selected by the shift are replaced.
    CHECK(ctx.v3.f32[0] == 1.0f);
    CHECK(ctx.v3.u16[2] == 0x3C00);
    CHECK(ctx.v3.u16[3] == 0xC000);
    CHECK(ctx.v3.u16[4] == 0x3800);
    CHECK(ctx.v3.u16[5] == 0x4200);
    CHECK(ctx.v3.f32[3] == 3.0f);
}

TEST(DecrementBranchUsesConditionBit)
{
    CHECK(Run(bdnzf_gt, 0, 10, 0).r3.u64 == 4);
    CHECK(Run(bdnzf_gt, 0, 2, 0).r3.u64 == 2);
}

TEST(DecrementBranchOutsideFunction)
{
    CHECK(Run(bdz_tail_call, 0, 1, 0).r3.u64 == 7);
    CHECK(Run(bdz_tail_call, 0, 2, 0).r3.u64 == 1);
}

TEST(SwitchIgnoresUpperHalfOfIndex)
{
    CHECK(Run(CODEGEN_SWITCH_CASE, 0, 0xFFFFFFFF, 0).r3.u64 == 10);
    CHECK(Run(CODEGEN_SWITCH_CASE, 0, 0x100000000, 0).r3.u64 == 11);
    CHECK(Run(CODEGEN_SWITCH_CASE, 0, 1, 0).r3.u64 == 12);
}
