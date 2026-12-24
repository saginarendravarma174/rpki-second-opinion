# Findings log (working notes)

2026-12-23, lab commit b4 of marokiki/pqc-rpki-lab main as cloned that day.

1. Bouncy Castle 1.87 verifies every published fixture in testdata/ (RSA, ML-DSA-44/65/87,
   composite ML-DSA-65 + P-256): certificate, CRL, one-time certificates, manifest and ROA.
2. second-opinion gives the same two VRPs as the lab's rp-validation-matrix for the RSA,
   pure ML-DSA-65, composite and mixed-tree fixtures, and rejects all 15 of the lab's negative
   repositories.
3. Trees signed by Bouncy Castle are accepted by the lab's patched rpki-client and Routinator.
4. Disagreements between checkers on consistent, correctly signed objects:
   a. SHA-256 digest with a composite signature: patched rpki-client rejects, patched Routinator
      accepts. The lab's cms-sha256-intrusion case only swaps the OID, so Routinator rejects it
      for "message digest mismatch" and the gap stays hidden.
   b. SignerInfo.signatureAlgorithm naming plain ML-DSA-65 on a composite key and signature:
      patched rpki-client accepts, patched Routinator rejects.
   c. One-time RSA key under a composite CA: both lab checkers accept.
