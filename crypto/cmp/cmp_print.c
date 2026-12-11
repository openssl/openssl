/*
 * Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
 * Copyright Siemens AG 2026
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

/* CMP functions for printing PKIMessages in human-readable form */

#include <inttypes.h> /* for PRId64 */
#include "cmp_local.h"
#include "internal/crmf.h" /* for ossl_crmf_msg_print() etc. */
#include "crypto/ctype.h" /* for ossl_isprint() */
#include "crypto/asn1.h" /* for ossl_asn1_time_print_ex() */

/* Get a BIO that prints to the given one, indenting each line */
static BIO *push_indent(BIO *bio, int indent)
{
    BIO *pbio = BIO_new(BIO_f_prefix());

    if (pbio == NULL)
        return NULL;
    if (BIO_set_indent(pbio, indent) <= 0) {
        BIO_free(pbio);
        return NULL;
    }
    return BIO_push(pbio, bio);
}

static void pop_indent(BIO *pbio)
{
    (void)BIO_pop(pbio);
    BIO_free(pbio);
}

static int print_int(BIO *bio, int indent, const char *title, const ASN1_INTEGER *a)
{
    int64_t val;

    if (a == NULL)
        return 1;
    if (BIO_printf(bio, "%*s%s: ", indent, "", title) <= 0)
        return 0;
    if (ASN1_INTEGER_get_int64(&val, a)) {
        if (BIO_printf(bio, "%" PRId64, val) <= 0)
            return 0;
    } else if (BIO_puts(bio, "0x") <= 0 || i2a_ASN1_INTEGER(bio, a) <= 0) {
        return 0;
    }
    return BIO_puts(bio, "\n") > 0;
}

/* print in hex, and if all chars are printable also as string */
static int print_octets(BIO *bio, int indent, const char *title, const ASN1_OCTET_STRING *os)
{
    const unsigned char *data;
    int i, len, printable;

    if (os == NULL)
        return 1;
    data = ASN1_STRING_get0_data(os);
    len = (int)ASN1_STRING_get_length(os);
    printable = len > 0;
    if (BIO_printf(bio, "%*s%s: ", indent, "", title) <= 0)
        return 0;
    for (i = 0; i < len; i++) {
        if (BIO_printf(bio, "%s%02X", i == 0 ? "" : ":", data[i]) <= 0)
            return 0;
        printable = printable && ossl_isprint(data[i]);
    }
    if (len == 0 && BIO_puts(bio, "(empty)") <= 0)
        return 0;
    if (printable && BIO_printf(bio, " (\"%.*s\")", len, data) <= 0)
        return 0;
    return BIO_puts(bio, "\n") > 0;
}

static int print_gname(BIO *bio, int indent, const char *title, const GENERAL_NAME *gn)
{
    if (gn == NULL)
        return 1;
    if (BIO_printf(bio, "%*s%s: ", indent, "", title) <= 0)
        return 0;
    if (gn->type == GEN_DIRNAME
        && X509_NAME_entry_count(gn->d.directoryName) == 0) {
        if (BIO_puts(bio, "NULL-DN") <= 0)
            return 0;
    } else if (!ossl_x509_print_general_name_brief(bio, gn)) {
        return 0;
    }
    return BIO_puts(bio, "\n") > 0;
}

static int print_time(BIO *bio, int indent, const char *title, const ASN1_TIME *tm)
{
    if (tm == NULL)
        return 1;
    return BIO_printf(bio, "%*s%s: ", indent, "", title) > 0
        /* on parse failure, "Bad time value" is printed and -1 is returned */
        && ossl_asn1_time_print_ex(bio, tm, ASN1_DTFLGS_RFC822) != 0
        && BIO_puts(bio, "\n") > 0;
}

/* print algorithm OID, followed by any OID parameter, such as an EC curve */
static int print_alg(BIO *bio, int indent, const char *title, const X509_ALGOR *alg)
{
    const ASN1_OBJECT *oid;
    const void *param;
    int ptype;

    if (alg == NULL)
        return 1;
    X509_ALGOR_get0(&oid, &ptype, &param, alg);
    return BIO_printf(bio, "%*s%s: ", indent, "", title) > 0
        && i2a_ASN1_OBJECT(bio, oid) > 0
        && (ptype != V_ASN1_OBJECT
            || (BIO_puts(bio, " (") > 0
                && i2a_ASN1_OBJECT(bio, param) > 0
                && BIO_puts(bio, ")") > 0))
        && BIO_puts(bio, "\n") > 0;
}

/*
 * Flags for printing untrusted text such that it cannot inject line breaks
 * or other control characters into the output: escape them as \XX (hex),
 * as well as all non-ASCII bytes, which covers C1 controls such as NEL (U+0085)
 * and CSI (U+009B), and Unicode line and paragraph separators (U+2028, U+2029)
 */
#define ESC_TEXT_FLAGS (ASN1_STRFLGS_ESC_CTRL | ASN1_STRFLGS_ESC_MSB | ASN1_STRFLGS_UTF8_CONVERT)

/* print text escaped, or a placeholder if it cannot be rendered; fail only on BIO error */
static int print_text(BIO *bio, const ASN1_STRING *str)
{
    if (ASN1_STRING_print_ex(NULL, str, ESC_TEXT_FLAGS) < 0) /* just a dry run */
        return BIO_puts(bio, "(cannot print string)") > 0;
    return ASN1_STRING_print_ex(bio, str, ESC_TEXT_FLAGS) >= 0;
}

static int print_freetext(BIO *bio, int indent, const char *title, const OSSL_CMP_PKIFREETEXT *text)
{
    int i, n = sk_ASN1_UTF8STRING_num(text);

    if (n <= 0)
        return 1;
    if (BIO_printf(bio, "%*s%s:\n", indent, "", title) <= 0)
        return 0;
    for (i = 0; i < n; i++) {
        const ASN1_UTF8STRING *str = sk_ASN1_UTF8STRING_value(text, i);

        if (BIO_printf(bio, "%*s\"", indent + 4, "") <= 0
            || !print_text(bio, str)
            || BIO_puts(bio, "\"\n") <= 0)
            return 0;
    }
    return 1;
}

static int print_pkisi(BIO *bio, int indent, const char *title, const OSSL_CMP_PKISI *si)
{
    char buf[OSSL_CMP_PKISI_BUFLEN];
    ASN1_UTF8STRING *str = NULL;
    int ok;

    if (si == NULL)
        return 1;
    if (BIO_printf(bio, "%*s%s: ", indent, "", title) <= 0)
        return 0;
    if (OSSL_CMP_snprint_PKIStatusInfo(si, buf, sizeof(buf)) == NULL)
        return BIO_puts(bio, "(cannot print PKIStatusInfo)\n") > 0;
    /* the text includes any statusString, so escape it */
    ok = (str = ASN1_UTF8STRING_new()) != NULL
        && ASN1_STRING_set1_string(str, buf)
        && print_text(bio, str);
    ASN1_UTF8STRING_free(str);
    return ok && BIO_puts(bio, "\n") > 0;
}

static int print_cert(BIO *bio, int indent, const X509 *cert)
{
    BIO *pbio = push_indent(bio, indent);
    int ret;

    if (pbio == NULL)
        return 0;
    ret = ossl_x509_print_ex_brief(pbio, cert, X509_FLAG_NO_EXTENSIONS);
    pop_indent(pbio);
    return ret;
}

static int print_certs(BIO *bio, int indent, const char *title, const STACK_OF(X509) *certs)
{
    int i, n = sk_X509_num(certs);

    if (n <= 0)
        return 1;
    if (BIO_printf(bio, "%*s%s: %d\n", indent, "", title, n) <= 0)
        return 0;
    for (i = 0; i < n; i++)
        if (!print_cert(bio, indent, sk_X509_value(certs, i)))
            return 0;
    return 1;
}

static int print_labeled_cert(BIO *bio, int indent, const char *label, const X509 *cert)
{
    if (cert == NULL)
        return 1;
    return BIO_printf(bio, "%*s%s:\n", indent, "", label) > 0
        && print_cert(bio, indent, cert);
}

static int print_algs(BIO *bio, int indent, const STACK_OF(X509_ALGOR) *algs)
{
    int i;

    for (i = 0; i < sk_X509_ALGOR_num(algs); i++)
        if (!print_alg(bio, indent, "algorithm", sk_X509_ALGOR_value(algs, i)))
            return 0;
    return 1;
}

static int print_oids(BIO *bio, int indent, const STACK_OF(ASN1_OBJECT) *oids)
{
    int i;

    for (i = 0; i < sk_ASN1_OBJECT_num(oids); i++)
        if (BIO_printf(bio, "%*s", indent, "") <= 0
            || i2a_ASN1_OBJECT(bio, sk_ASN1_OBJECT_value(oids, i)) <= 0
            || BIO_puts(bio, "\n") <= 0)
            return 0;
    return 1;
}

static int print_gnames(BIO *bio, int indent, const char *title, const GENERAL_NAMES *gns)
{
    int i;

    for (i = 0; i < sk_GENERAL_NAME_num(gns); i++)
        if (!print_gname(bio, indent, title, sk_GENERAL_NAME_value(gns, i)))
            return 0;
    return 1;
}

static int print_crl(BIO *bio, int indent, const X509_CRL *crl)
{
    STACK_OF(X509_REVOKED) *revoked = X509_CRL_get_REVOKED(crl);
    int ind = indent + 4;

    return BIO_printf(bio, "%*sCRL\n", indent, "") > 0
        && BIO_printf(bio, "%*sIssuer: ", ind, "") > 0
        && ossl_x509_print_name_brief(bio, X509_CRL_get_issuer(crl))
        && BIO_puts(bio, "\n") > 0
        && print_time(bio, ind, "Last Update", X509_CRL_get0_lastUpdate(crl))
        && print_time(bio, ind, "Next Update", X509_CRL_get0_nextUpdate(crl))
        && BIO_printf(bio, "%*sRevoked Certificates: %d\n", ind, "",
               revoked == NULL ? 0 : sk_X509_REVOKED_num(revoked))
        > 0;
}

static int print_crls(BIO *bio, int indent, const STACK_OF(X509_CRL) *crls)
{
    int i;

    for (i = 0; i < sk_X509_CRL_num(crls); i++)
        if (!print_crl(bio, indent, sk_X509_CRL_value(crls, i)))
            return 0;
    return 1;
}

static int print_crlstatuslist(BIO *bio, int indent, const STACK_OF(OSSL_CMP_CRLSTATUS) *list)
{
    int i, ind = indent + 4;

    for (i = 0; i < sk_OSSL_CMP_CRLSTATUS_num(list); i++) {
        DIST_POINT_NAME *dpn;
        GENERAL_NAMES *issuer;
        ASN1_TIME *thisUpdate;

        if (!OSSL_CMP_CRLSTATUS_get0(sk_OSSL_CMP_CRLSTATUS_value(list, i),
                &dpn, &issuer, &thisUpdate)
            || BIO_printf(bio, "%*sCRLStatus:\n", indent, "") <= 0)
            return 0;
        if (issuer != NULL) {
            if (!print_gnames(bio, ind, "issuer", issuer))
                return 0;
        } else if (dpn->type == 0) { /* DistributionPointName: fullName */
            if (!print_gnames(bio, ind, "distributionPoint", dpn->name.fullname))
                return 0;
        } else if (BIO_printf(bio, "%*sdistributionPoint: (relative name)\n", ind, "") <= 0) {
            return 0;
        }
        if (!print_time(bio, ind, "thisUpdate", thisUpdate))
            return 0;
    }
    return 1;
}

static int print_keyspec(BIO *bio, int indent, const OSSL_CMP_ATAVS *keyspec)
{
    int i;

    for (i = 0; i < sk_OSSL_CRMF_ATTRIBUTETYPEANDVALUE_num(keyspec); i++) {
        const OSSL_CRMF_ATTRIBUTETYPEANDVALUE *atav = sk_OSSL_CRMF_ATTRIBUTETYPEANDVALUE_value(keyspec, i);

        switch (OBJ_obj2nid(atav->type)) {
        case NID_id_regCtrl_algId:
            if (!print_alg(bio, indent, "algId", atav->value.algId))
                return 0;
            break;
        case NID_id_regCtrl_rsaKeyLen:
            if (!print_int(bio, indent, "rsaKeyLen", atav->value.rsaKeyLen))
                return 0;
            break;
        default:
            if (BIO_printf(bio, "%*s", indent, "") <= 0
                || i2a_ASN1_OBJECT(bio, atav->type) <= 0
                || BIO_puts(bio, "\n") <= 0)
                return 0;
        }
    }
    return 1;
}

/* print the value of the given ITAV as far as it is present and supported */
static int print_itav_value(BIO *bio, int indent, const OSSL_CMP_ITAV *itav)
{
    if (itav->infoValue.ptr == NULL)
        return 1;

    switch (OBJ_obj2nid(itav->infoType)) {
    case NID_id_it_implicitConfirm:
        return 1;
    case NID_id_it_confirmWaitTime:
        return print_time(bio, indent, "time", itav->infoValue.confirmWaitTime);
    case NID_id_it_caProtEncCert:
        return print_cert(bio, indent - 4, itav->infoValue.caProtEncCert);
    case NID_id_it_signKeyPairTypes:
        return print_algs(bio, indent, itav->infoValue.signKeyPairTypes);
    case NID_id_it_encKeyPairTypes:
        return print_algs(bio, indent, itav->infoValue.encKeyPairTypes);
    case NID_id_it_preferredSymmAlg:
        return print_alg(bio, indent, "algorithm", itav->infoValue.preferredSymmAlg);
    case NID_id_it_caKeyUpdateInfo:
        return print_labeled_cert(bio, indent, "oldWithNew", itav->infoValue.caKeyUpdateInfo->oldWithNew)
            && print_labeled_cert(bio, indent, "newWithOld", itav->infoValue.caKeyUpdateInfo->newWithOld)
            && print_labeled_cert(bio, indent, "newWithNew", itav->infoValue.caKeyUpdateInfo->newWithNew);
    case NID_id_it_currentCRL:
        return print_crl(bio, indent, itav->infoValue.currentCRL);
    case NID_id_it_unsupportedOIDs:
        return print_oids(bio, indent, itav->infoValue.unsupportedOIDs);
    case NID_id_it_keyPairParamReq:
        return BIO_printf(bio, "%*s", indent, "") > 0
            && i2a_ASN1_OBJECT(bio, itav->infoValue.keyPairParamReq) > 0
            && BIO_puts(bio, "\n") > 0;
    case NID_id_it_keyPairParamRep:
        return print_alg(bio, indent, "algorithm", itav->infoValue.keyPairParamRep);
    case NID_id_it_revPassphrase:
        return BIO_printf(bio, "%*s(encrypted)\n", indent, "") > 0;
    case NID_id_it_origPKIMessage:
        return BIO_printf(bio, "%*smessages: %d\n", indent, "",
                   sk_OSSL_CMP_MSG_num(itav->infoValue.origPKIMessage))
            > 0;
    case NID_id_it_suppLangTags:
        return print_freetext(bio, indent, "languages", itav->infoValue.suppLangTagsValue);
    case NID_id_it_certProfile:
        return print_freetext(bio, indent, "profiles", itav->infoValue.certProfile);
    case NID_id_it_caCerts:
        return print_certs(bio, indent, "certificates", itav->infoValue.caCerts);
    case NID_id_it_rootCaCert:
        return print_cert(bio, indent - 4, itav->infoValue.rootCaCert);
    case NID_id_it_rootCaKeyUpdate:
        return print_labeled_cert(bio, indent, "newWithNew", itav->infoValue.rootCaKeyUpdate->newWithNew)
            && print_labeled_cert(bio, indent, "newWithOld", itav->infoValue.rootCaKeyUpdate->newWithOld)
            && print_labeled_cert(bio, indent, "oldWithNew", itav->infoValue.rootCaKeyUpdate->oldWithNew);
    case NID_id_it_certReqTemplate:
        return (itav->infoValue.certReqTemplate->certTemplate == NULL
                   || ossl_crmf_certtemplate_print(bio, itav->infoValue.certReqTemplate->certTemplate, indent))
            && (sk_OSSL_CRMF_ATTRIBUTETYPEANDVALUE_num(itav->infoValue.certReqTemplate->keySpec) <= 0
                || (BIO_printf(bio, "%*skeySpec:\n", indent, "") > 0
                    && print_keyspec(bio, indent + 4, itav->infoValue.certReqTemplate->keySpec)));
    case NID_id_it_crlStatusList:
        return print_crlstatuslist(bio, indent, itav->infoValue.crlStatusList);
    case NID_id_it_crls:
        return print_crls(bio, indent, itav->infoValue.crls);
    default:
        return BIO_printf(bio, "%*s(value not printed)\n", indent, "") > 0;
    }
}

static int print_itavs(BIO *bio, int indent, const char *title, const STACK_OF(OSSL_CMP_ITAV) *itavs, int print_none)
{
    int i, n = sk_OSSL_CMP_ITAV_num(itavs);

    if (n <= 0)
        return !print_none || BIO_printf(bio, "%*s%s: (none)\n", indent, "", title) > 0;
    if (BIO_printf(bio, "%*s%s:\n", indent, "", title) <= 0)
        return 0;
    for (i = 0; i < n; i++) {
        const OSSL_CMP_ITAV *itav = sk_OSSL_CMP_ITAV_value(itavs, i);

        if (BIO_printf(bio, "%*s", indent + 4, "") <= 0
            || i2a_ASN1_OBJECT(bio, OSSL_CMP_ITAV_get0_type(itav)) <= 0
            || BIO_puts(bio, "\n") <= 0
            || !print_itav_value(bio, indent + 8, itav))
            return 0;
    }
    return 1;
}

static int print_header(BIO *bio, int indent, const OSSL_CMP_PKIHEADER *hdr)
{
    int ind = indent + 4;

    return BIO_printf(bio, "%*sHeader:\n", indent, "") > 0
        && print_int(bio, ind, "pvno", hdr->pvno)
        && print_gname(bio, ind, "sender", hdr->sender)
        && print_gname(bio, ind, "recipient", hdr->recipient)
        && print_time(bio, ind, "messageTime", hdr->messageTime)
        && print_alg(bio, ind, "protectionAlg", hdr->protectionAlg)
        && print_octets(bio, ind, "senderKID", hdr->senderKID)
        && print_octets(bio, ind, "recipKID", hdr->recipKID)
        && print_octets(bio, ind, "transactionID", hdr->transactionID)
        && print_octets(bio, ind, "senderNonce", hdr->senderNonce)
        && print_octets(bio, ind, "recipNonce", hdr->recipNonce)
        && print_freetext(bio, ind, "freeText", hdr->freeText)
        && print_itavs(bio, ind, "generalInfo", hdr->generalInfo, 0);
}

static int print_crmf_msgs(BIO *bio, int indent, const OSSL_CRMF_MSGS *msgs)
{
    int i;

    for (i = 0; i < sk_OSSL_CRMF_MSG_num(msgs); i++)
        if (!ossl_crmf_msg_print(bio, sk_OSSL_CRMF_MSG_value(msgs, i), indent))
            return 0;
    return 1;
}

static int print_p10cr(BIO *bio, int indent, const X509_REQ *csr)
{
    BIO *pbio = push_indent(bio, indent);
    int ret;

    if (pbio == NULL)
        return 0;
    /* omit attributes, which may contain secrets such as a challengePassword */
    ret = ossl_x509_req_print_ex(pbio, csr, XN_FLAG_ONELINE_BRIEF, X509_FLAG_NO_ATTRIBUTES, 1);
    pop_indent(pbio);
    return ret;
}

static int print_certrep(BIO *bio, int indent, const OSSL_CMP_CERTREPMESSAGE *crepmsg)
{
    int i, ind = indent + 4;

    if (!print_certs(bio, indent, "caPubs", crepmsg->caPubs))
        return 0;
    for (i = 0; i < sk_OSSL_CMP_CERTRESPONSE_num(crepmsg->response); i++) {
        const OSSL_CMP_CERTRESPONSE *crep = sk_OSSL_CMP_CERTRESPONSE_value(crepmsg->response, i);
        const OSSL_CMP_CERTIFIEDKEYPAIR *ckp = crep->certifiedKeyPair;

        if (BIO_printf(bio, "%*sCertResponse:\n", indent, "") <= 0
            || !print_int(bio, ind, "certReqId", crep->certReqId)
            || !print_pkisi(bio, ind, "status", crep->status))
            return 0;
        if (ckp == NULL)
            continue;
        if (ckp->certOrEncCert != NULL) {
            if (ckp->certOrEncCert->type == OSSL_CMP_CERTORENCCERT_CERTIFICATE) {
                if (!print_cert(bio, ind - 4, ckp->certOrEncCert->value.certificate))
                    return 0;
            } else if (BIO_printf(bio, "%*s(encrypted certificate)\n", ind, "") <= 0) {
                return 0;
            }
        }
        if (ckp->privateKey != NULL
            && BIO_printf(bio, "%*s(encrypted private key)\n", ind, "") <= 0)
            return 0;
    }
    return 1;
}

static int print_rr(BIO *bio, int indent, const OSSL_CMP_REVREQCONTENT *rr)
{
    int i;

    for (i = 0; i < sk_OSSL_CMP_REVDETAILS_num(rr); i++) {
        const OSSL_CMP_REVDETAILS *rd = sk_OSSL_CMP_REVDETAILS_value(rr, i);

        if (BIO_printf(bio, "%*sRevDetails:\n", indent, "") <= 0
            || !ossl_crmf_certtemplate_print(bio, rd->certDetails, indent + 4))
            return 0;
        if (sk_X509_EXTENSION_num(rd->crlEntryDetails) > 0
            && !X509V3_extensions_print(bio, "crlEntryDetails", rd->crlEntryDetails, 0, indent + 4))
            return 0;
    }
    return 1;
}

static int print_rp(BIO *bio, int indent, const OSSL_CMP_REVREPCONTENT *rp)
{
    int i, n;

    for (i = 0; i < sk_OSSL_CMP_PKISI_num(rp->status); i++)
        if (!print_pkisi(bio, indent, "status", sk_OSSL_CMP_PKISI_value(rp->status, i)))
            return 0;
    for (i = 0; i < sk_OSSL_CRMF_CERTID_num(rp->revCerts); i++)
        if (BIO_printf(bio, "%*srevCert:\n", indent, "") <= 0
            || !ossl_crmf_certid_print(bio, sk_OSSL_CRMF_CERTID_value(rp->revCerts, i), indent + 4))
            return 0;
    n = sk_X509_CRL_num(rp->crls);
    return n <= 0 || BIO_printf(bio, "%*sCRLs: %d\n", indent, "", n) > 0;
}

static int print_certconf(BIO *bio, int indent, const OSSL_CMP_CERTCONFIRMCONTENT *cc)
{
    int i, ind = indent + 4;

    if (sk_OSSL_CMP_CERTSTATUS_num(cc) <= 0)
        return BIO_printf(bio, "%*s(no CertStatus)\n", indent, "") > 0;
    for (i = 0; i < sk_OSSL_CMP_CERTSTATUS_num(cc); i++) {
        const OSSL_CMP_CERTSTATUS *cs = sk_OSSL_CMP_CERTSTATUS_value(cc, i);

        if (BIO_printf(bio, "%*sCertStatus:\n", indent, "") <= 0
            || !print_int(bio, ind, "certReqId", cs->certReqId)
            || !print_octets(bio, ind, "certHash", cs->certHash)
            || !print_alg(bio, ind, "hashAlg", cs->hashAlg)
            || !print_pkisi(bio, ind, "statusInfo", cs->statusInfo))
            return 0;
    }
    return 1;
}

static int print_pollreq(BIO *bio, int indent, const OSSL_CMP_POLLREQCONTENT *prc)
{
    int i;

    for (i = 0; i < sk_OSSL_CMP_POLLREQ_num(prc); i++)
        if (!print_int(bio, indent, "certReqId", sk_OSSL_CMP_POLLREQ_value(prc, i)->certReqId))
            return 0;
    return 1;
}

static int print_pollrep(BIO *bio, int indent, const OSSL_CMP_POLLREPCONTENT *prc)
{
    int i, ind = indent + 4;

    for (i = 0; i < sk_OSSL_CMP_POLLREP_num(prc); i++) {
        const OSSL_CMP_POLLREP *pr = sk_OSSL_CMP_POLLREP_value(prc, i);

        if (BIO_printf(bio, "%*sPollRep:\n", indent, "") <= 0
            || !print_int(bio, ind, "certReqId", pr->certReqId)
            || !print_int(bio, ind, "checkAfter", pr->checkAfter)
            || !print_freetext(bio, ind, "reason", pr->reason))
            return 0;
    }
    return 1;
}

static int print_error(BIO *bio, int indent, const OSSL_CMP_ERRORMSGCONTENT *emc)
{
    return print_pkisi(bio, indent, "pKIStatusInfo", emc->pKIStatusInfo)
        && print_int(bio, indent, "errorCode", emc->errorCode)
        && print_freetext(bio, indent, "errorDetails", emc->errorDetails);
}

static int print_body(BIO *bio, int indent, const OSSL_CMP_PKIBODY *body)
{
    int ind = indent + 4;

    if (BIO_printf(bio, "%*sBody: %s\n", indent, "", ossl_cmp_bodytype_to_string(body->type)) <= 0)
        return 0;

    switch (body->type) {
    case OSSL_CMP_PKIBODY_IR:
    case OSSL_CMP_PKIBODY_CR:
    case OSSL_CMP_PKIBODY_KUR:
        /* value.ir is same for cr and kur */
        return print_crmf_msgs(bio, ind, body->value.ir);
    case OSSL_CMP_PKIBODY_P10CR:
        return print_p10cr(bio, ind, body->value.p10cr);
    case OSSL_CMP_PKIBODY_IP:
    case OSSL_CMP_PKIBODY_CP:
    case OSSL_CMP_PKIBODY_KUP:
        /* value.ip is same for cp and kup */
        return print_certrep(bio, ind, body->value.ip);
    case OSSL_CMP_PKIBODY_RR:
        return print_rr(bio, ind, body->value.rr);
    case OSSL_CMP_PKIBODY_RP:
        return print_rp(bio, ind, body->value.rp);
    case OSSL_CMP_PKIBODY_CERTCONF:
        return print_certconf(bio, ind, body->value.certConf);
    case OSSL_CMP_PKIBODY_PKICONF:
        return 1;
    case OSSL_CMP_PKIBODY_POLLREQ:
        return print_pollreq(bio, ind, body->value.pollReq);
    case OSSL_CMP_PKIBODY_POLLREP:
        return print_pollrep(bio, ind, body->value.pollRep);
    case OSSL_CMP_PKIBODY_ERROR:
        return print_error(bio, ind, body->value.error);
    case OSSL_CMP_PKIBODY_GENM:
    case OSSL_CMP_PKIBODY_GENP:
        /* value.genm is same for genp */
        return print_itavs(bio, ind, "InfoTypeAndValue", body->value.genm, 1);
    default:
        return BIO_printf(bio, "%*s(contents not printed)\n", ind, "") > 0;
    }
}

int ossl_cmp_msg_print(BIO *bio, const OSSL_CMP_MSG *msg, int indent)
{
    if (bio == NULL || msg == NULL || msg->header == NULL || msg->body == NULL) {
        ERR_raise(ERR_LIB_CMP, CMP_R_NULL_ARGUMENT);
        return 0;
    }
    if (!print_header(bio, indent, msg->header)
        || !print_body(bio, indent, msg->body))
        return 0;
    if (msg->protection != NULL
        && !ossl_x509_print_bytes_brief(bio, indent, "Protection", ASN1_STRING_get0_data(msg->protection),
            ASN1_STRING_get_length(msg->protection)))
        return 0;
    return print_certs(bio, indent, "extraCerts", msg->extraCerts);
}

/* Does not use ossl_cmp_print_log() because its buffer size is limited. */
int ossl_cmp_log_msg_at(const OSSL_CMP_CTX *ctx, const char *func, const char *file, int line,
    const char *intro, const OSSL_CMP_MSG *msg)
{
    BIO *bio;
    const char *type_str;
    char *str = NULL;
    long len = 0;
    int printed, ret = 0;

    if (ctx == NULL || msg == NULL) {
        ERR_raise(ERR_LIB_CMP, CMP_R_NULL_ARGUMENT);
        return 0;
    }
    if (ctx->log_cb == NULL || ctx->log_verbosity < OSSL_CMP_LOG_TRACE)
        return 1; /* nothing to do */

    /* printing must not change the error queue, e.g., on an INTEGER too large for int64 */
    ERR_set_mark();
    type_str = ossl_cmp_bodytype_to_string(OSSL_CMP_MSG_get_bodytype(msg));
    printed = (bio = BIO_new(BIO_s_mem())) != NULL
        && (intro == NULL || BIO_printf(bio, "%s message %s:\n", type_str, intro) > 0)
        /* on failure to render some field, still log what has been printed so far */
        && (ossl_cmp_msg_print(bio, msg, 4)
            || BIO_puts(bio, "\n    (cannot print the CMP message)\n") > 0)
        && BIO_write(bio, "", 1) == 1 /* terminate string */
        && (len = BIO_get_mem_data(bio, &str)) > 1;
    ERR_pop_to_mark();

    if (printed) {
        long i;

        /*
         * Text from the message has been escaped while printing it, but as a
         * safeguard against any further control characters, e.g., in certificate
         * extensions, replace all of them except line breaks before logging.
         */
        for (i = 0; i < len - 1; i++)
            if (str[i] != '\n' && ((unsigned char)str[i] < 0x20 || str[i] == 0x7f))
                str[i] = '.';
        if (str[len - 2] == '\n')
            str[len - 2] = '\0'; /* strip trailing newline */
        ret = ctx->log_cb(func, file, line, OSSL_CMP_LOG_TRACE, str) != 0;
    }
    BIO_free(bio);
    return ret;
}

int OSSL_CMP_MSG_log(const OSSL_CMP_CTX *ctx, const char *intro, const OSSL_CMP_MSG *msg)
{
    return ossl_cmp_log_msg_at(ctx, OPENSSL_FUNC, OPENSSL_FILE, OPENSSL_LINE, intro, msg);
}
