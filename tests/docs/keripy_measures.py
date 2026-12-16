"""What keripy accepts on its own, for the last section of ``docs/why-heti.md``.

Not a module to import. ``test_why_heti.py`` appends this file to the keripy version's setup block
from the page, so the names it uses (``resolve``, ``receipt``, ``oobi``, ``anchor``, ``grant``,
``take``, keripy's own imports) are the page's, and runs the result with keripy alone through
``keripy_witnesses.py``. Each measurement prints one line that the test holds to a fixed value.
"""

import tempfile

from keri.app.keeping import riKey
from keri.core import Diger


def next_key_under_the_passcode():
    """A Habery reopened with nothing but its passcode yields the identifier's next private key."""
    home, bran = tempfile.mkdtemp(), Salter().qb64[2:23]
    with habbing.openHby(name="measure", headDirPath=home, bran=bran, temp=False) as hby:
        hab = hby.makeHab(name="mine")
        pre, committed = hab.pre, hab.kever.ndigers[0]
    with habbing.openHby(name="measure", headDirPath=home, bran=bran, temp=False) as hby:
        upcoming = hby.ks.pubs.get(riKey(pre, ri=1)).pubs[0]
        signer = hby.ks.pris.get(upcoming, decrypter=hby.mgr.decrypter)
        matches = Diger(ser=signer.verfer.qb64b, code=committed.code).qb64 == committed.qb64
    print("the next private key, read with the passcode alone, matches the commitment:", matches)


async def schema_violation_is_granted():
    """keripy's IPEX handler takes in a grant of a credential its own Schemer refuses."""
    issuing = habbing.Habery(name="issuer", temp=True, bran=Salter().qb64[2:23])
    holding = habbing.Habery(name="holder", temp=True, bran=Salter().qb64[2:23])
    witnesses = await TemporaryWitnesses(count=2).start()
    issuer = issuing.makeHab(name="club", toad=2,
                             wits=[await resolve(issuing, url) for url in witnesses.oobis])
    holder = holding.makeHab(name="ada", toad=2,
                             wits=[await resolve(holding, url) for url in witnesses.oobis])
    for hby, hab in ((issuing, issuer), (holding, holder)):
        await receipt(hby, hab)
    await resolve(holding, oobi(issuer))
    with open(SCHEMA_FILE, encoding="utf-8") as file:
        schemer = Schemer(sed=json.load(file))
    for hby in (issuing, holding):
        hby.db.schema.pin(keys=(schemer.said,), val=schemer)
    registries = Regery(hby=issuing, name="issuer", temp=True)
    registry = registries.makeRegistry(name="membership", prefix=issuer.pre)
    await anchor(issuing, issuer, registry, registries.store.event(registry.regk))
    acdc = acdcmap(israid=issuer.pre, uuid=Noncer().qb64, regid=registry.regk,
                   schema=schemer.said, iseaid=holder.pre,
                   attribute=dict(d="", u=Noncer().qb64, dt="2026-10-09T12:00:00+00:00",
                                  memberName="Ada Lovelace", role="president"))
    blinder, issued = registry.blind(acdc=acdc, state="issued", salt=Salter().qb64)
    await anchor(issuing, issuer, registry, issued)
    try:
        schemer.verify(raw=acdc.raw)
        print("Schemer.verify accepts a role the schema does not allow")
    except Exception:
        print("Schemer.verify refuses a role the schema does not allow")
    granted, tel = grant(issuer, holder.pre, acdc, blinder, registries)
    holder_registries = Regery(hby=holding, name="holder", temp=True)
    await resolve(holding, oobi(issuer))
    rever = regeventing.Rever(reger=holder_registries.baser, db=holding.db)
    for event in tel:
        rever.processEvent(event)
    exchanger = Exchanger(hby=holding, handlers=[])
    loadHandlers(hby=holding, exc=exchanger, notifier=notifying.Notifier(hby=holding),
                 rgy=holder_registries)
    Parser(exc=exchanger).parse(ims=bytearray(granted), framed=False)
    exn = Parser(version=Vrsn_2_0).parse(ims=bytearray(granted), framed=False,
                                         processive=False)[0].serder
    print("keripy's IPEX handler accepted the grant of it:",
          holding.db.exns.get(keys=(exn.said,)) is not None)
    for regery in (registries, holder_registries):
        regery.close()
    for hby in (issuing, holding):
        hby.close()
    await witnesses.stop()


async def measure():
    next_key_under_the_passcode()
    await schema_violation_is_granted()
