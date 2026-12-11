"""The half that holds keys: maintain your own facets and produce anchored evidence with them.

A LOCKBOX is the store, a FACET is one face a party presents — exactly one transferable AID with
its own KEL — and a party is many of them (`this.i` @3v6pr7st, @9ezdh7cn). ``OwnFacet`` adds what
only a key-holder can do; ``OtherFacet`` adds what only applies to somebody else's.

heti owns the lockbox and everything keripy inside it (@3qsuwul8): no ``Habery``, ``Hab``,
``Keeper``, ``Manager``, ``Doer`` or ``Doist`` crosses this boundary in either direction.

The consume half must never import this package. That is the keystore-free posture @r5w4np
preserves, and it is enforced structurally rather than by review.
"""

from . import keripatch  # noqa: F401  replaces three keripy methods until the pin moves (@7e4n6uzq, @3hdhgz66, @2efs0w8j)
from .algorithms import Algorithm
from .copies import ONE_TIME, Presentation
from .archive import CONTACT, WITNESS, Backup, Reresolution, Restoration
from .courier import CREDENTIAL, DELEGATE, MULTISIG, Courier, Delivery
from .credentials import HELD, ISSUED, CredentialEntry
from .declaring import TESTNET, Inherited
from .disclosing import disclose
from .egress import Egress
from .exchanging import Exchange
from .facets import Facet, OtherFacet, OwnFacet
from .grouping import (GroupFacet, GroupGrant, GroupMember, GroupProposal,
                       GroupRotation, JointGrant, Membership)
from .ipex import AdmitResult, HeldGrant
from .keystate import (DEFAULT_KEY_STATE, AskWatcher, AskWitnesses, Consult, KeyStatePolicy,
                       UseHeld)
from .offline import OfflineAdmitResult
from .lockbox import Lockbox
from .notifying import Anchored
from .observed import ObservedTel, RegistrySource
from .pending import Pending
from .registries import DirectIssuance, Issuance, Registry, Revocation
from .schemas import SchemaEntry, SchemaField
from .lockbox import new_passcode
from .sealing import new_recovery_code
from .signers import ExternalSigner, HsmProfile, SignerKeys, SoftwareSigner, ThrottledSigner
from .verifying import (AT_ACT, CURRENT, FAR_BYTES_LIMIT, FAR_LIMIT, HEAD, AcdcVerdict,
                        LinkStanding, Observation, SignedAcdcVerdict, WardAuthorizationEvidence,
                        read_acdc)

__all__ = ["AT_ACT", "CURRENT", "FAR_BYTES_LIMIT", "FAR_LIMIT", "HEAD", "LinkStanding",
           "AskWatcher", "AskWitnesses", "Consult", "DEFAULT_KEY_STATE", "KeyStatePolicy",
           "UseHeld",
           "AcdcVerdict", "AdmitResult", "Anchored", "OfflineAdmitResult", "Algorithm", "Backup", "CONTACT",
           "CREDENTIAL", "Courier",
           "CredentialEntry", "DELEGATE", "Delivery", "DirectIssuance", "Egress", "Exchange", "Facet", "disclose",
           "GroupFacet", "GroupGrant", "GroupMember", "GroupProposal", "GroupRotation",
           "HELD", "HeldGrant", "ISSUED", "Inherited", "JointGrant",
           "Issuance", "Lockbox", "MULTISIG", "Membership", "Observation", "ObservedTel", "OtherFacet", "OwnFacet", "Pending",
           "Registry", "RegistrySource", "Reresolution", "Restoration", "Revocation", "SchemaEntry", "SchemaField",
           "ExternalSigner", "HsmProfile", "SignerKeys", "SoftwareSigner", "ThrottledSigner",
           "TESTNET", "WITNESS", "SignedAcdcVerdict", "WardAuthorizationEvidence",
           "new_passcode", "new_recovery_code", "ONE_TIME", "Presentation", "read_acdc"]

# A store error keripy caught and re-raised as one of its own reaches a caller by its own name
# (@023sxlw5). Wrapped here, over everything published and the heti classes beneath it, so a verb
# added later is covered without anyone remembering to cover it.
from heti.anchored import stores as _stores  # noqa: E402 — after the surface it wraps

for _published in {base for name in __all__ if isinstance(globals()[name], type)
                   for base in globals()[name].__mro__ if base.__module__.startswith("heti.")}:
    _stores.surface(_published)
del _published
