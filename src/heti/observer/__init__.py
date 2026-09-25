"""A verifier's Observer: the verifier-controlled half of revocation without phone-home
(@0q284rh8).

The issuer's Registrar (bakobo/witness) pushes one signed batch of TEL heads per window. The
Observer subscribes once, judges every pushed chain against the issuer's KEL as heti gathers it,
keeps each registry's newest verified chain across restarts, and answers a verifier's
``RegistrySource`` over loopback. It never sees a credential, a holder AID or a SMAID. The wire
protocol is ours; no specification defines one yet.

Run it as its own process: ``python -m heti.observer``.
"""
