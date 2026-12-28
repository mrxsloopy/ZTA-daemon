#!/bin/bash
set -e
cd "$(dirname "$0")"
# --- Generate CA's private key and self-signed certificate ---
openssl req -x509 -newkey rsa:2048 -days 3650 -nodes -keyout ca.key -out ca-cert.pem -subj "/CN=ZTA Demo Root CA"

# --- Leaf certificate, signed by a CA (*) ---
# Generate private key and certificate signing request (CSR) for subject (Admin)
openssl req -newkey rsa:2048 -nodes -keyout admin.key -out admin.csr \
  -subj "/CN=admin/OU=admin" \
  -addext "subjectAltName=URI:spiffe://zta.demo/user/admin"
# Use CA's private key to sign admin's CSR and get back the signed certificate
openssl x509 -req -in admin.csr -CA ca-cert.pem -CAkey ca.key -out admin.pem -days 365

# analogue (*) for Alice
openssl req -newkey rsa:2048 -nodes -keyout alice.key -out alice.csr \
  -subj "/CN=alice/OU=employee" \
  -addext "subjectAltName=URI:spiffe://zta.demo/user/alice"
openssl x509 -req -in alice.csr -CA ca-cert.pem -CAkey ca.key -out alice.pem -days 365 -copy_extensions copy

# --- Revoked ---
# analogue (*) for Dan, but it is compromised
openssl req -newkey rsa:2048 -nodes -keyout dan-revoked.key -out dan-revoked.csr \
  -subj "/CN=dan/OU=contractor" \
  -addext "subjectAltName=URI:spiffe://zta.demo/user/dan"
openssl x509 -req -in dan-revoked.csr -CA ca-cert.pem -CAkey ca.key -out dan-revoked.pem -days 365

# --- Expired ---
# analogue (*) for Bob, but specifying an invalid date
openssl req -newkey rsa:2048 -nodes -keyout bob-expired.key -out bob-expired.csr \
  -subj "/CN=bob/OU=employee" \
  -addext "subjectAltName=URI:spiffe://zta.demo/user/bob"
openssl x509 -req -in bob-expired.csr -CA ca-cert.pem -CAkey ca.key -out bob-expired.pem \
  -not_before 20250101000000Z \
  -not_after 20250201000000Z
openssl x509 -in bob-expired.pem -noout -enddate -text

# --- Fingerprint ---
# Generate a fingerprint from the subject's certificate using SHA256
for cert in alice admin dan-revoked bob-expired; do
    echo "--- $cert ---"
    openssl x509 -in "$cert.pem" -fingerprint -sha256 -noout
done

# --- CRL (list of revoked certificates) ---
FPR=$(openssl x509 -in dan-revoked.pem -fingerprint -sha256 -noout | cut -d= -f2)
{
    echo "# crl.txt — revoked certificates (SHA-256 fingerprint)"
    echo "$FPR"
} > crl.txt
echo "CRL written to crl.txt:"
cat crl.txt

# --- Issuer server (daemon) ---
# "chmod 600" for all files at once & generate private key ed25519
umask 077
openssl genpkey -algorithm ED25519 -out daemon.key

# CSR request with SAN
openssl req -new -key daemon.key -out daemon.csr -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,URI:spiffe://zta.demo/daemon/pdp"

# sh based method, CA signature
printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,URI:spiffe://zta.demo/daemon/pdp\n" \
  | openssl x509 -req -in daemon.csr -CA ca-cert.pem -CAkey ca.key -CAcreateserial \
      -out daemon.pem -days 365 -sha256 -extfile -

openssl verify -CAfile ca-cert.pem daemon.pem    # fail-fast test !OK = stop

# --- Issue PEP certificate (gateway identity) ---
umask 077
openssl genpkey -algorithm ED25519 -out pep.key

# OU=serviceaccount — role PEP
openssl req -new -key pep.key -out pep.csr -subj "/CN=pep/OU=serviceaccount" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,URI:spiffe://zta.demo/pep"

# Dual EKU: serverAuth (clients connect to the PEP) + clientAuth (the PEP connects to the PDP)
printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1,URI:spiffe://zta.demo/pep\n" \
  | openssl x509 -req -in pep.csr -CA ca-cert.pem -CAkey ca.key -CAcreateserial \
      -out pep.pem -days 365 -sha256 -extfile -

chmod 644 pep.pem

# --- Export PEP fingerprint for daemon's --trusted-pep flag ---
openssl x509 -in pep.pem -noout -fingerprint -sha256 | sed 's/.*=//' > pep.fp

# --- Self-check: chain must be valid ---
openssl verify -CAfile ca-cert.pem daemon.pem
openssl verify -CAfile ca-cert.pem pep.pem

echo "lab ready:"
echo "  daemon.pem  OK"
echo "  pep.pem     OK"
echo "  pep.fp      $(cat pep.fp)"
