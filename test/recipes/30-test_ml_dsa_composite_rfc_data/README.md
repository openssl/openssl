RFC 10073 and RFC 10082 test vectors
==================================

These are public test keys, not deployment credentials.

The five certificate and PKCS#8 key pairs and message.bin are taken from
[RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E).
PEM line wrapping was changed; the DER and message bytes were not changed.
The corresponding raw keys and signatures are used in the EVP test data.

rfc10082-signed-data.der is the decoded CMS example in
[RFC 10082 Appendix B](https://www.rfc-editor.org/rfc/rfc10082.html#appendix-B).
It is signed by the MLDSA65-ECDSA-P256-SHA512 test certificate.

Copyright (c) 2026 IETF Trust and the persons identified as the RFC document
authors. All rights reserved. The documents are subject to BCP 78 and the
[IETF Trust Legal Provisions](https://trustee.ietf.org/license-info) in effect
on their publication dates. Code Components extracted from these documents
are provided under the Revised BSD License, without warranty:

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. Neither the name of Internet Society, IETF or IETF Trust, nor the names of
   specific contributors, may be used to endorse or promote products derived
   from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
