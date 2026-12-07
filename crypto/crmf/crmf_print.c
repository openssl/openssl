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
        && ossl_x509_print_name_brief(bio, name)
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

int ossl_crmf_certid_print(BIO *bio, const OSSL_CRMF_CERTID *cid, int indent)
{
    if (bio == NULL || cid == NULL) {
        ERR_raise(ERR_LIB_CRMF, CRMF_R_NULL_ARGUMENT);
        return 0;
    }
    return BIO_printf(bio, "%*sIssuer: ", indent, "") > 0
        && ossl_x509_print_general_name_brief(bio, cid->issuer)
        && BIO_puts(bio, "\n") > 0
        && print_serial(bio, "Serial Number", cid->serialNumber, indent);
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
            && atav->value.oldCertID != NULL
            && !ossl_crmf_certid_print(bio, atav->value.oldCertID, indent + 8))
            return 0;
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
    if (ps->algorithmIdentifier != NULL
        && (BIO_printf(bio, "%*sSignature Algorithm: ", indent, "") <= 0
            || i2a_ASN1_OBJECT(bio, ps->algorithmIdentifier->algorithm) <= 0
            || BIO_puts(bio, "\n") <= 0))
        return 0;
    if (ps->signature != NULL
        && (BIO_printf(bio, "%*sSignature Value:\n", indent, "") <= 0
            || !X509_signature_dump(bio, ps->signature, indent + 4)))
        return 0;
    return 1;
}

int ossl_crmf_certtemplate_print(BIO *bio, const OSSL_CRMF_CERTTEMPLATE *tmpl, int indent)
{
    const OSSL_CRMF_OPTIONALVALIDITY *validity;
    const STACK_OF(X509_EXTENSION) *exts;
    int ind = indent + 4;

    if (bio == NULL || tmpl == NULL) {
        ERR_raise(ERR_LIB_CRMF, CRMF_R_NULL_ARGUMENT);
        return 0;
    }
    validity = tmpl->validity;
    exts = tmpl->extensions;

    if (BIO_printf(bio, "%*sCertificate Template:\n", indent, "") <= 0)
        return 0;
    if (tmpl->version != NULL
        && BIO_printf(bio, "%*sVersion: %ld\n", ind, "", ASN1_INTEGER_get(tmpl->version) + 1) <= 0)
        return 0;
    if (!print_serial(bio, "Serial Number", tmpl->serialNumber, ind)
        || !print_name(bio, "Issuer", tmpl->issuer, ind))
        return 0;
    if (validity != NULL
        && !ossl_x509_print_validity(bio, ind, validity->notBefore, validity->notAfter))
        return 0;
    if (!print_name(bio, "Subject", tmpl->subject, ind)
        || (tmpl->publicKey != NULL && !ossl_x509_print_pubkey(bio, ind, tmpl->publicKey)))
        return 0;
    return sk_X509_EXTENSION_num(exts) <= 0
        || X509V3_extensions_print(bio, "X509v3 extensions", exts, 0, ind);
}

int ossl_crmf_msg_print(BIO *bio, const OSSL_CRMF_MSG *crm, int indent)
{
    int ind = indent + 4;

    if (bio == NULL || crm == NULL || crm->certReq == NULL) {
        ERR_raise(ERR_LIB_CRMF, CRMF_R_NULL_ARGUMENT);
        return 0;
    }

    if (BIO_printf(bio, "%*sCertificate Request Message: (in CRMF)\n", indent, "") <= 0
        || BIO_printf(bio, "%*scertReqId: %d\n", ind, "", OSSL_CRMF_MSG_get_certReqId(crm)) <= 0
        || !ossl_crmf_certtemplate_print(bio, crm->certReq->certTemplate, ind))
        return 0;
    if (!print_attributes(bio, "Controls", crm->certReq->controls, ind)
        || !print_attributes(bio, "Registration Info", crm->regInfo, ind))
        return 0;
    if (BIO_printf(bio, "%*sProof of Possession: %s\n", ind, "",
            crm->popo == NULL ? "(none)" : popo_type_to_string(crm->popo->type))
        <= 0)
        return 0;
    if (crm->popo != NULL && crm->popo->type == OSSL_CRMF_POPO_SIGNATURE)
        return print_popo_signature(bio, crm->popo->value.signature, ind + 4);
    return 1;
}
