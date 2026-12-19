# Local HTTPS test identity

This self-signed certificate and matching private key are synthetic public test
fixtures, used only by `api_bootstrap_transport_test.dart` on loopback. They are
not trusted by the system, never installed, and not part of the application
bundle. The client test constructs a separate trust context containing only
this certificate. Its SAN is `api-bootstrap.invalid` and its extended key
usage is server authentication; validity is 1 June 2019 – 1 January 2040.

On macOS, dart:io evaluates server trust with the Security framework, which
applies Apple's TLS server certificate requirements even to a test anchor: an
extended key usage with server authentication, and at most 825 days of
validity for a certificate issued on or after 1 July 2019. The start date
before July 2019 keeps the long validity of this fixture acceptable there.
Reissue it with the same key:

```sh
openssl req -x509 -new -key private-key.pem -sha256 -subj "/CN=api-bootstrap.invalid" \
  -not_before 20190601000000Z -not_after 20400101000000Z \
  -addext "subjectAltName=DNS:api-bootstrap.invalid" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" \
  -addext "extendedKeyUsage=serverAuth" -out certificate.pem
```
