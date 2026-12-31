#pragma once

#include <cstdint>

// Every case is a function, CodegenCaseStride bytes apart from the previous one. A BLR is appended to all of them.
constexpr uint32_t CodegenBase = 0x82000000;
constexpr uint32_t CodegenCaseStride = 0x40;

// The generator adds a jump table with r11 as the index at the first instruction of this case.
#define CODEGEN_SWITCH_CASE switch_index_upper_half

#define CODEGEN_CASES(X) \
    X(nand_rc, 0x7C832BB9)     /* nand.   r3, r4, r5 */ \
    X(nor_rc, 0x7C8328F9)      /* nor.    r3, r4, r5 */ \
    X(orc_rc, 0x7C832B39)      /* orc.    r3, r4, r5 */ \
    X(cntlzw_rc, 0x7C830035)   /* cntlzw. r3, r4 */ \
    X(cntlzd_rc, 0x7C830075)   /* cntlzd. r3, r4 */ \
    X(mulhw_rc, 0x7C642897)    /* mulhw.  r3, r4, r5 */ \
    X(mulld_rc, 0x7C6429D3)    /* mulld.  r3, r4, r5 */ \
    X(divd_rc, 0x7C642BD3)     /* divd.   r3, r4, r5 */ \
    X(clrldi_rc, 0x78830021)   /* clrldi. r3, r4, 32 */ \
    X(rldicl_rc, 0x78834221)   /* rldicl. r3, r4, 8, 40 */ \
    X(rldicr_rc, 0x78834225)   /* rldicr. r3, r4, 8, 40 */ \
    X(rldimi_rc, 0x7883422D)   /* rldimi. r3, r4, 8, 40 */ \
    X(rlwimi_rc, 0x5083043F)   /* rlwimi. r3, r4, 0, 16, 31 */ \
    X(rotlw_rc, 0x5C83283F)    /* rotlw.  r3, r4, r5 */ \
    X(rotldi_rc, 0x78834001)   /* rotldi. r3, r4, 8 */ \
    X(sld_rc, 0x7C832837)      /* sld.    r3, r4, r5 */ \
    X(srd_rc, 0x7C832C37)      /* srd.    r3, r4, r5 */ \
    X(srad_rc, 0x7C832E35)     /* srad.   r3, r4, r5 */ \
    X(sradi_rc, 0x7C832675)    /* sradi.  r3, r4, 4 */ \
    X(divw, 0x7C642BD6)        /* divw    r3, r4, r5 */ \
    X(divwu, 0x7C642B96)       /* divwu   r3, r4, r5 */ \
    X(divd, 0x7C642BD2)        /* divd    r3, r4, r5 */ \
    X(divdu, 0x7C642B92)       /* divdu   r3, r4, r5 */ \
    X(sraw, 0x7C832E30)        /* sraw    r3, r4, r5 */ \
    X(srad, 0x7C832E34)        /* srad    r3, r4, r5 */ \
    X(rlwimi_wrapped, 0x50830706) /* rlwimi r3, r4, 0, 28, 3 */ \
    X(fctid, 0xFC20165C)       /* fctid   f1, f2 */ \
    X(fctidz, 0xFC20165E)      /* fctidz  f1, f2 */ \
    X(mfocrf_cr0, 0x7C780026)  /* mfocrf  r3, 0x80 */ \
    X(mfocrf_cr6, 0x7C702026)  /* mfocrf  r3, 0x02 */ \
    X(vcmpgtub_rc, 0x10642E06) /* vcmpgtub. v3, v4, v5 */ \
    X(vcmpgtuh_rc, 0x10642E46) /* vcmpgtuh. v3, v4, v5 */ \
    X(vpkd3d128_same_register, 0x18761E50) /* vpkd3d128 v3, v3, 5, 2, 1 */ \
    X(bdnzf_gt, \
        0x7C8903A6,            /* mtctr   r4 */ \
        0x38600000,            /* li      r3, 0 */ \
        0x38630001,            /* addi    r3, r3, 1 */ \
        0x2B030003,            /* cmplwi  cr6, r3, 3 */ \
        0x4019FFF8)            /* bdnzf   4*cr6+gt, -8 */ \
    X(bdz_tail_call, \
        0x7C8903A6,            /* mtctr   r4 */ \
        0x4240003C,            /* bdz     bdz_tail_call_target */ \
        0x38600001)            /* li      r3, 1 */ \
    X(bdz_tail_call_target, \
        0x38600007)            /* li      r3, 7 */ \
    X(switch_index_upper_half, \
        0x39640001,            /* addi    r11, r4, 1 */ \
        0x2B0B0001,            /* cmplwi  cr6, r11, 1 */ \
        0x4199001C,            /* bgt     cr6, default */ \
        0x60000000,            /* nop */ \
        0x4E800420,            /* bctr */ \
        0x3860000A,            /* li      r3, 10 */ \
        0x4E800020,            /* blr */ \
        0x3860000B,            /* li      r3, 11 */ \
        0x4E800020,            /* blr */ \
        0x3860000C)            /* li      r3, 12 */
