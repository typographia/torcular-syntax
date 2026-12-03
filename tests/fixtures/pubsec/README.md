# Adobe.PubSec fixture

- pubsec_s5.pdf: pdfium FRC 3.5 conformance file
  (testing/corpus/fx/FRC_3.5_part1/FRC_3.5_Filter_PubSec_SubFilter_s5.pdf).
  Encrypted with /Filter /Adobe.PubSec, /SubFilter /adbe.pkcs7.s5, /V 4,
  /R 131102 (FRC-specific value), /CFM /AESV2, /Length 128, /EncryptMetadata
  true, /StmF and /StrF /DefaultCryptFilter.
- recipient.pem: the matching certificate and RSA private key, extracted from
  pkcs_12_phantom.pfx (password 111111, see the corpus Introduction.txt) with
  openssl pkcs12 -legacy.  Subject CN=pkcs#12_phantom, serial
  55ED0171FCBB22AA4F5BC3B9D79906DC, matching the EnvelopedData recipientInfo.

The reader currently rejects the file with "unsupported security handler:
Adobe.PubSec"; tests/pubsec.rs pins that diagnostic until the handler is
implemented.
