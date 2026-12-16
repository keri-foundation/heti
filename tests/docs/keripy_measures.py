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


async def measure():
    next_key_under_the_passcode()
