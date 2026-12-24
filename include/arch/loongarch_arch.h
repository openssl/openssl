/*
 * Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
#ifndef OSSL_CRYPTO_LOONGARCH_ARCH_H
#define OSSL_CRYPTO_LOONGARCH_ARCH_H

#ifndef __ASSEMBLER__
extern unsigned int OPENSSL_loongarch_hwcap_P;
#endif

/*
 * HWCAP bits as the kernel reports them in AT_HWCAP.  The names differ
 * from the ones the Linux uapi headers use, so that including both is
 * not a conflict.
 */
#define LOONGARCH_HWCAP_CPUCFG (1 << 0)
#define LOONGARCH_HWCAP_LAM (1 << 1)
#define LOONGARCH_HWCAP_UAL (1 << 2)
#define LOONGARCH_HWCAP_FPU (1 << 3)
#define LOONGARCH_HWCAP_LSX (1 << 4)
#define LOONGARCH_HWCAP_LASX (1 << 5)
#define LOONGARCH_HWCAP_CRC32 (1 << 6)
#define LOONGARCH_HWCAP_COMPLEX (1 << 7)
#define LOONGARCH_HWCAP_CRYPTO (1 << 8)
#define LOONGARCH_HWCAP_LVZ (1 << 9)
#define LOONGARCH_HWCAP_LBT_X86 (1 << 10)
#define LOONGARCH_HWCAP_LBT_ARM (1 << 11)
#define LOONGARCH_HWCAP_LBT_MIPS (1 << 12)
#define LOONGARCH_HWCAP_PTW (1 << 13)
#define LOONGARCH_HWCAP_LSPW (1 << 14)
#define LOONGARCH_HWCAP_SCQ (1 << 15)
#define LOONGARCH_HWCAP_LAM_BH (1 << 16)
#define LOONGARCH_HWCAP_LAMCAS (1 << 17)
#define LOONGARCH_HWCAP_DIV32 (1 << 18)

#endif
