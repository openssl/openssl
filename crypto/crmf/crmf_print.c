/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright Siemens AG 2026
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* CRMF functions for printing CRMF structures in human-readable form */

#include "crmf_local.h"
#include "crypto/x509.h" /* for ossl_x509_print_name_brief() etc. */

static int print_name(BIO *bio, const char *title, const X509_NAME *name, int indent)
{
    if (name == NULL)
        return 1;
    return BIO_printf(bio, "%*s%s: ", indent, "", title) > 0
        /* like in ossl_x509_print_ex_brief(): no spaces around '=' */
        && X509_NAME_print_ex(bio, name, 0, XN_FLAG_ONELINE & ~XN_FLAG_SPC_EQ) >= 0
        && BIO_puts(bio, "\n") > 0;
}

static int print_serial(BIO *bio, const char *title, const ASN1_INTEGER *sn, int indent)
{
    if (sn == NULL)
        return 1;
    return BIO_printf(bio, "%*s%s:", indent, "", title) > 0
        && ossl_serial_number_print(bio, sn, indent + 4) == 0
        && BIO_puts(bio, "\n") > 0;
}

static int print_attributes(BIO *bio, const char *title,
    const STACK_OF(OSSL_CRMF_ATTRIBUTETYPEANDVALUE) *atavs, int indent)
{
    int i, n = sk_OSSL_CRMF_ATTRIBUTETYPEANDVALUE_num(atavs);

    if (n <= 0)
        return 1;
    if (BIO_printf(bio, "%*s%s:\n", indent, "", title) <= 0)
        return 0;
    for (i = 0; i < n; i++) {
        const OSSL_CRMF_ATTRIBUTETYPEANDVALUE *atav = sk_OSSL_CRMF_ATTRIBUTETYPEANDVALUE_value(atavs, i);

        if (BIO_printf(bio, "%*s", indent + 4, "") <= 0
            || i2a_ASN1_OBJECT(bio, atav->type) <= 0
            || BIO_puts(bio, "\n") <= 0)
            return 0;
        if (OBJ_obj2nid(atav->type) == NID_id_regCtrl_oldCertID
            && atav->value.oldCertID != NULL) {
            const OSSL_CRMF_CERTID *cid = atav->value.oldCertID;

            if (cid->issuer->type == GEN_DIRNAME) {
                if (!print_name(bio, "Issuer", cid->issuer->d.directoryName, indent + 8))
                    return 0;
            } else if (BIO_printf(bio, "%*sIssuer: ", indent + 8, "") <= 0
                || GENERAL_NAME_print(bio, cid->issuer) <= 0
                || BIO_puts(bio, "\n") <= 0) {
                return 0;
            }
            if (!print_serial(bio, "Serial Number", cid->serialNumber, indent + 8))
                return 0;
        }
    }
    return 1;
}

static const char *popo_type_to_string(int type)
{
    switch (type) {
    case OSSL_CRMF_POPO_RAVERIFIED:
        return "raVerified";
    case OSSL_CRMF_POPO_SIGNATURE:
        return "signature";
    case OSSL_CRMF_POPO_KEYENC:
        return "keyEncipherment";
    case OSSL_CRMF_POPO_KEYAGREE:
        return "keyAgreement";
    default:
        return "(unknown)";
    }
}

static int print_popo_signature(BIO *bio, const OSSL_CRMF_POPOSIGNINGKEY *ps, int indent)
{
    if (ps == NULL)
        return 1;
    if (ps->poposkInput != NULL
        && BIO_printf(bio, "%*s(with POPOSigningKeyInput)\n", indent, "") <= 0)
        return 0;
    return ossl_x509_print_signature_brief(bio, indent, ps->algorithmIdentifier, ps->signature);
}

/*
 * Print the given CRMF message in human-readable form,
 * in a style similar to X509_REQ_print_ex(), for logging and debugging.
 * Returns 1 on success, 0 on error.
 */
int ossl_crmf_msg_print(BIO *bio, const OSSL_CRMF_MSG *crm)
{
    const OSSL_CRMF_CERTTEMPLATE *tmpl;
    const OSSL_CRMF_OPTIONALVALIDITY *validity;
    const STACK_OF(X509_EXTENSION) *exts;

    if (bio == NULL || crm == NULL || crm->certReq == NULL
        || (tmpl = crm->certReq->certTemplate) == NULL) {
        ERR_raise(ERR_LIB_CRMF, CRMF_R_NULL_ARGUMENT);
        return 0;
    }
    validity = tmpl->validity;
    exts = tmpl->extensions;

    if (BIO_puts(bio, "Certificate Request Message: (in CRMF)\n") <= 0
        || BIO_printf(bio, "%4scertReqId: %d\n", "", OSSL_CRMF_MSG_get_certReqId(crm)) <= 0
        || BIO_printf(bio, "%4sCertificate Template:\n", "") <= 0)
        return 0;
    if (tmpl->version != NULL
        && BIO_printf(bio, "%8sVersion: %ld\n", "", ASN1_INTEGER_get(tmpl->version)) <= 0)
        return 0;
    if (!print_serial(bio, "Serial Number", tmpl->serialNumber, 8)
        || !print_name(bio, "Issuer", tmpl->issuer, 8))
        return 0;
    if (validity != NULL
        && !ossl_x509_print_validity(bio, 8, validity->notBefore, validity->notAfter, 0))
        return 0;
    if (!print_name(bio, "Subject", tmpl->subject, 8)
        || (tmpl->publicKey != NULL && !ossl_x509_print_pubkey(bio, 8, tmpl->publicKey, 1, 1)))
        return 0;
    if (sk_X509_EXTENSION_num(exts) > 0
        && !X509V3_extensions_print(bio, "X509v3 extensions", exts, 0, 8))
        return 0;
    if (!print_attributes(bio, "Controls", crm->certReq->controls, 4)
        || !print_attributes(bio, "Registration Info", crm->regInfo, 4))
        return 0;
    if (BIO_printf(bio, "%4sProof of Possession: %s\n", "",
            crm->popo == NULL ? "(none)" : popo_type_to_string(crm->popo->type))
        <= 0)
        return 0;
    if (crm->popo != NULL && crm->popo->type == OSSL_CRMF_POPO_SIGNATURE)
        return print_popo_signature(bio, crm->popo->value.signature, 8);
    return 1;
}
