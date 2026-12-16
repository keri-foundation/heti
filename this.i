# heti — Intent Tree (this.i)
#
# Source of truth for heti's intentions and the decisions that follow from them (dev/methodology.md).
# Code and docs are derived from this tree. Each consequential decision is recorded here, in its own
# commit, before the code that implements it.
#
# Ids are opaque and survive renames, so an @ref keeps resolving. A v1 id lives in `nid:` and is
# exactly 8 digit-first bech32 characters (alphabet qpzry9x8gf2tvdw0s3jn54khce6mu7l — no b, i, o or
# 1); digit-first makes it lexically disjoint from prose, so an @ref in a commit message cannot
# collide with an ordinary word. It is MINTED BY `i id` AND ONLY BY THE TOOL — never chosen by a
# human or a model, which is what keeps meaning out of ids at the source. `id:` holds a grandfathered
# legacy id ([a-z2-7]{6,12}); readers prefer `nid:` where a node carries both. Format owned by
# dhh1128/intent — see its code-format.md §3.2.
# Hand-made ids merged before the minter was enforced (#12/#13, and four that sat in `nid:`) are
# grandfathered under `id:` rather than re-minted, as code-format.md §3.2 requires, because other
# repos and the tick ledger cite them by those values.

heti lets any Bakobo process participate in a KERI/ACDC verifiable ecosystem = goal:
  id: q4m7tk
  why: >
    heti exists so any Bakobo process can participate in a KERI/ACDC verifiable ecosystem — prove and
    verify — as an ergonomic party runtime over keripy, instead of each consumer (imbu, stewards,
    cesrview) re-deriving that machinery from raw keripy. Chose a standalone OSS library, peer to
    keripy, over folding it into imbu — rejected because open-loop verification
    (imbu@kp5l4o) requires the verify path to be OSS-inspectable, and multiple non-imbu consumers
    depend on it. Tradeoff: a separate repo + devops footprint and a later imbu-integration cost, for
    an independent, testable, publishable foundation the ecosystem shares. imbu depends on heti;
    imbu's authority/Decision layer never leaks down into it. UPDATED 2026-10-14: imbu is to be
    donated alongside heti under Apache-2.0, so "imbu" no longer describes it and the
    inspectability reason no longer separates the two — an OSS imbu would be inspectable too. The
    separation stands on what remains: the non-imbu consumers, and the layering, which keeps
    imbu's authority and policy out of a library that has no opinion about either.
  children:

    Disclosure tests inspect the verifier's LMDB after each grant = decision:
      nid: 4m43hzee
      why: >-
        A wire-level conceal check can pass while a parser, escrow, or credential cache writes
        the original value to the verifier's database. The M4 falsifier therefore uses a
        separate verifier lockbox, resolves issuers over witnessed OOBIs, admits the over-21
        aggregate, photo-only Core, and county presentation grants, and scans every data.mdb
        byte stream after each step
        for the values still withheld. Reading the whole file includes stale pages, so it is
        stricter than asking the current API to list live records. The check is for plaintext
        attribute values the verifier had no right to receive, not a proof that no encoding
        of the value exists or that LMDB is an erasure mechanism. The holder's full credentials
        stay in the issuer-side lockbox, never in the verifier's setup.

    A county presentation is a holder-issued registry credential resting on disclosed sources = decision:
      nid: 0fr3307d
      why: >-
        The holder issues a fresh sedi-present-county ACDC to the verifier into the holder's
        presentation registry. Its two I2I edges name the holder's Core and Residence copies;
        the Residence reaches Core and Core reaches the State's real agency credential. The
        grant signs the presentation as its root and names each source ACDC and TEL in a.far,
        so admit can verify the entire graph before signing a receipt. The root remains the
        one-item a.o required by the pinned IPEX builder; the far manifest is how multiple
        sources travel with it. Rejected silently accepting a county claim with a missing
        source: the edge walker must reach and verify both named credentials and their TELs.
        The schema's rd is required, because a registry-held presentation must bind to its
        own TEL and be independently revocable. The schema owner published this shape on
        presentation-rd at f536bba: county EOkso5ZxAnIOO4j8D8zsfxx2ECn0MB0Ml8A0sZx-6qT0
        and compactable Residence EDg5tBqnVFoGILBgIknKs-0CHv3au4GczuPgjf4jx1X2.
      children:
        The presentation registry must be the registry each identity source named = decision:
          nid: 4t2zqly8
          why: >-
            Core and Residence put the holder's chosen presentation-registry SAID in their
            attribute a.rd, while the holder's county or age-portrait presentation puts its
            actual registry SAID at the top-level rd. The schemas leave source a.rd optional
            to preserve Sam's published credential shape, so schema validation alone cannot
            bind these facts. Once the ordinary far-node walk resolves edges and verifies standing,
            the verifier requires the presentation rd to equal a.rd on its identity edge's
            Core, and on its residence edge's Residence for county. A missing, withheld, or
            different a.rd refuses with one named proof error, after far-node standing is
            checked but before edge predicates are judged, so a withheld a.rd gets that
            named refusal even though it also hides the issuee an I2I predicate needs.
            The age credential on an
            age-portrait's age edge is not an identity source and has no such requirement.
            Only the pinned county 2.0.0 and age-portrait 4.0.0 schema SAIDs select these
            SEDI presentation profiles. A different SAID declaring the same credentialType
            is refused by name before any profile fields are read. A future schema revision
            needs explicit review and an allowlist update; its label alone has no authority.
            Rejected comparing a source's top-level rd: that is the State's issuance registry,
            not the holder's presentation registry the source committed to.

    A disclosed blinder is verified by the registry core before any credential verdict = decision:
      nid: 3zy8whss
      why: >-
        A blinded TEL head carries a commitment to state rather than the public state itself.
        The presented disclosure must therefore be passed to the pinned fork's vet(blinder=)
        on verify_acdc and admit; heti cannot infer issued state from the TEL alone. A stale,
        wrong, or undecodable disclosure supplied by the caller is a named
        unverified-blind refusal, never a malformed-registry diagnosis or an issued verdict.
        An absent disclosure for a blinded head is instead a named missing-evidence refusal:
        the caller has not supplied a proof to verify, so calling it unverified would confuse
        absence with failed verification. A caller can carry the blinder as
        the fork's Blinder or its CESR bytes/text, with size bounded before parsing. Rejected
        reimplementing the blind-state digest check in heti: vet is already the authority for
        both the commitment and the state it discloses. The disclosed block is evidence for
        verification, not a command to update the verifier's registry store.
      children:
        A holder retains the verified blind disclosure with its credential evidence = decision:
          nid: 27c2xttx
          why: >-
            Rechecking an admitted credential must judge the same evidence that admission
            accepted. A blinded TEL head cannot disclose its state from the ACDC and chain
            alone, so retaining only those two bytes makes a later recheck falsely refuse.
            Keep the disclosed blinder in the holder's facet-affine credential store, pass it
            to the ordinary verify_acdc judgment on recheck, and remove it when a later
            retained copy has no disclosure or the credential is forgotten. Store the CESR
            bytes, never the issued verdict: a disclosure is evidence and still needs fresh
            verification against the retained chain. The extra local sub-db is justified by
            that repeatability; refusing to retain an otherwise valid blinded credential
            would make admit's signed receipt and the holder's later record disagree.
            A holder can re-grant the retained ACDC and TEL and separately convey the stored
            blinder for the recipient's admit(blinder=). The grant wire has no blinder slot;
            this separate evidence transport is an explicit caller obligation, not a claim
            that the grant bytes alone can carry a blinded credential to completion.

    A ward authorization rests on a live guardianship and one named ward = decision:
      nid: 7fmmstlv
      why: >-
        MG uses schema main's Guardian 3.0.0, Ward Core 1.0.0 and Ward AuthZ 1.0.0
        profiles. The State issues Guardian to Gal and Ward Core to Wyn; Gal issues
        Ward AuthZ to Wyn from her own registry. The existing far-node walk checks
        every credential and its latest presented registry standing, and keripy
        judges the NI2I, I2I and E1E operators. Two equalities are still absent
        from those operators: Guardian a.ward.i must name the issuee of Ward Core,
        and Ward AuthZ's authority edge must name the same Guardian that its
        subject Ward Core names. Check these against verified, expanded far nodes
        and refuse missing, withheld or different values by named proof errors.
        A valid graph alone grants no action. A verifier's requested statutory
        scope, route and capability must be checked against Guardian a.scope and
        a.powers and Ward AuthZ a.authz.rc by the consuming policy; heti does not
        choose a route-to-scope mapping for an application. The verdict exposes
        those authenticated fields in a read-only evidence projection, and the MG
        integration oracle makes the action decision from that projection. This
        keeps the boundary the conductor confirmed: heti says genuine; imbu says
        authorized. A compacted AuthZ attribute section also hides its issuee,
        which its subject E1E edge needs; the standard edge verifier refuses it
        rather than issuing a verdict with guessed route evidence.

        Revocation uses standard edge validity, with no historical NI2I mode.
        Revoking Guardian invalidates Gal's old act-for-Wyn graph and Wyn's old
        guardian-edged Ward Core. The State may issue Wyn a new Ward Core linked
        to a new live guardianship; a guardian-free replacement instead uses the
        ordinary Core schema, because the Ward Core schema requires its edge.
        Revoking Ward AuthZ alone leaves Guardian valid but refuses the action.
        This corrects the summit plan's earlier claim that the old Ward Core
        would survive its guardian's revocation, per the conductor's ruling on
        2026-09-23.
        The profile projection trusts exactly the published Guardian 3.0.0, Ward Core
        1.0.0 and Ward AuthZ 1.0.0 schema SAIDs and versions. learn_schema accepts any
        SAID-valid schema, so credentialType is descriptive data, not permission to read
        a.scope, a.powers or a.authz.rc as these profiles' authorization evidence.
        Refuse a schema that claims one of the known SEDI profile types under an unpinned
        SAID, before indexing its attributes. An unrelated schema still receives generic
        ACDC verification. A revision earns profile behavior only through an explicit pin.

    Direct ACDCs are issued with a KEL seal and travel without TEL = decision:
      id: fxcd5cjr
      why: >
        The SEDI IAR schema excludes rd, so a registry cannot issue it, while the existing
        verifier accepts a registry-less ACDC only when its issuer's KEL seals its SAID.
        Give OwnFacet a direct issue verb that validates before anchoring, retains the
        credential, and returns its bytes and KEL. IPEX names the direct credential as its
        sole origin and carries no TEL; admission verifies the issuer seal before signing a
        receipt. Rejected accepting Sam's signature-only vector as evidence because a
        detached signature lacks the KEL-seal proof the anchored verifier requires.
        Direct credentials have no registry revocation path; callers must choose them only
        for schemas and lifetimes where that limitation is acceptable.
        A group cannot use this one-signer verb: it has no joint direct-issue anchor
        ceremony. The refusal must resolve the canonical facet from the lockbox and AID,
        not trust the public handle's Python class. Anyone can construct an OwnFacet for
        a group AID; a class check on that handle lets a single member write a direct
        seal into the group's KEL. This is the same authority boundary the registry's
        _demand_solely_mine already enforces, applied before direct issue builds bytes.
      children:
        A pending direct seal keeps its credential and a retry resumes it = decision:
          id: vmjnjp4l
          why: >
            Witnessing can fail after the issuer writes the seal locally. If the nonce-bearing
            ACDC were retained only after witnessing, a retry would have neither its bytes nor
            the nonce needed to rebuild its SAID, making an already written seal unusable.
            Retain the bytes once the local KEL actually contains their seal, even if receipts
            remain pending, and rebuild a retry from those retained nonces before comparing the
            caller's content. Rejected blindly returning whichever credential the last KEL
            event names, because a retry with different attributes must not be mistaken for the
            prior act. A pending unrelated event still settles and stops without issuing.

    The layering cut is ephemeral vs anchored, not prove vs verify = ++anchored decision:
      id: z5n3rp
      why: >
        A raw signature answers only "does this verify right now?" — it cannot place a signing event in
        time relative to a compromise or rotation, so it is EPHEMERAL evidence, defenceless against
        retrograde attack (papers/was.md). ANCHORED signatures fix this with tamper-evident records
        (KELs/TELs) that prove how a signing event relates to key-state changes, enabling historical
        audit, survival across rotations, and retrograde immunity — KERI's whole reason to exist. So
        heti's seam is evidentiary strength (anchoring), NOT prove-vs-verify and NOT AID-presence:
        a bare Ed25519 keypair can be rendered as a non-transferable AID, yet it has no KEL and is
        still only checkable "now"; and every signature is accountable in the moment, so accountability
        is not the line either. The EPHEMERAL bundle is bare-key sign/verify; everything anchored
        (KEL/TEL) belongs to the other. Tradeoff: verification complexity concentrates in the anchored
        bundle, beyond the thin ephemeral surface, deliberately.
      children:

        The anchored bundle splits into a keystore-free consume half and a party produce half = decision:
          id: k7t2mq
          why: >
            Anchored VERIFY (replay anyone's KEL/TEL, place a signature in key-state time) needs no
            secrets — keripy's verify primitives are keystore-free — while anchored PRODUCE (maintain
            YOUR OWN KEL: rotation, anchoring) needs a keystore and an AID. Chose to factor the anchored
            bundle into a keystore-free consume half and a keystore-holding produce half because even a
            full accountable party (imbu) spends most verify-time in the consume half on others' evidence, so the
            split is good factoring independent of any external consumer. Rejected entangling verify with
            the keystore, which would foreclose the keystore-free posture (@r5w4np) and repeat the
            mistake imbu's Agent-seam warns against. Tradeoff: an enforced import boundary to maintain.
          children:

            The anchored-consume contract is one verdict over CESR-plus-provenance evidence = decision:
              id: nh3txp
              why: >
                The interface @lg5q7y left to settle, fixed in four parts.
                RESULT: one type, carrying the AID, the key state the signature was valid under, the
                evidence it was computed from, and an agreement record — which sources agreed, lagged,
                diverged, or stayed silent. One type rather than two because @lg5q7y removed the defer
                mode a second, weaker type would have described.
                EVIDENCE: raw CESR, carrying its own provenance. Chose raw CESR over a parsed proof
                set because the bytes are what every KERI implementation already consumes, so a third
                party's re-verification is exact rather than a re-derivation of heti's parse. Rejected a
                structured proof set of parsed events, which would introduce heti's parse as a second
                thing to trust, and rejected bare CESR carrying no provenance at all, which makes
                omission undetectable in principle (@oiuds2, bakobo/watcher@bv2wr4). How provenance is
                carried is @4ixjgb's, and it is not a sidecar.
                TEMPORAL ADDRESSING: both verify calls take `as_of`, addressing a point in the KEL's own
                history — a sequence number or an event SAID — defaulting to None, which means the latest
                event in the evidence and cannot mean now, because verification does no I/O. Chose
                now-by-default because a request carries a self-asserted signing timestamp, so defaulting
                to the moment the request CLAIMS would let an attacker nominate the key state to be judged
                against, and a signature made under a since-rotated key would pass; auditing a past
                artifact, where accepting a past key state is the whole intent, becomes an explicit
                argument instead. A wall-clock `as_of` raises e.feature.unsupported.addressing.time.f
                rather than being honoured, because mapping an instant to a KEL location runs through
                somebody's asserted timestamps — the controller's own `dt`, which a malicious controller
                writes, or a witness's locally observed first-seen — so accepting a bare datetime would
                bury a choice of whose clock to believe. Rejected shipping it with a silent default source;
                deferred until a caller can name the source, as with the non-HTTP context (@t6h3vz).
                A VERDICT CARRIES ONLY WHAT HETI VERIFIED. Asserted values belong in provenance, marked as
                delivery metadata, never among the verdict's own claims. Consequence for shipped code:
                EphemeralVerdict — renamed from VerifyResult on @lg5q7y's vocabulary — drops its timestamp
                field, because the caller supplied the headers it came from, so returning it added nothing
                but an implication of endorsement heti had explicitly declined to earn (@p3w5kq). Also
                EphemeralKey.sign returns qb64 bytes rather than a keripy Cigar, so no keripy type crosses
                the public boundary at all. Tradeoff: both are breaking changes, free at v0.0.0 (@r5w4np).
              children:

                A Verifier session owns the watcher set and the tiered cache = decision:
                  id: wklziv
                  why: >
                    The consume half is entered two ways, and the split is structural rather than a
                    convenience. Module-level `verify`, `verify_request`, and `resolve_key_state` are pure
                    and synchronous over evidence the caller already holds; a `Verifier` session holds the
                    watcher set and the freshness-tiered cache (@j5r4mt) and gathers lazily behind async
                    methods of the same names. Chose a session because the cache @j5r4mt requires has
                    nowhere else to live — a module-level function cannot hold one — and because a watcher
                    set is configuration a caller states once rather than repeats per call. Chose to keep
                    the pure functions public rather than private helpers, because they are what a third
                    party re-verifying from bytes alone needs (imbu@kp5l4o) and what a test suite can drive
                    with no I/O whatsoever. Rejected a single always-async surface, which forces asyncio on
                    callers who need none and forfeits @y3f6nk's property that exactly one function touches
                    the hio bridge; rejected letting `evidence` be a parameter that might instead be a
                    watcher set, which makes one name's purity depend on an argument's type. Tradeoff: two
                    entry shapes to document and keep behaviourally identical, with real risk of drift.
                    NAMING: the verb is `verify`, and the object is named only where a context binds it.
                    `verify_request` assembles an HTTP signature base and delegates to `verify`, mirroring
                    the split the ephemeral dialect already has internally, and a future file context adds
                    `verify_file` beside it. Rejected `verify_request` as the general anchored verb:
                    anchored evidence is verified about ACDCs, KELs, and arbitrary signed bytes, so naming
                    the surface after HTTP would overfit the one context that happens to ship first.
                    NUANCED 2026-08-06, on contact with keripy. "Pure" here means no NETWORK I/O, no
                    shared state, deterministic, and nothing external to trust — not that the call
                    touches no filesystem API at all. keripy's Kevery accumulates into a Baser, and LMDB
                    has no anonymous mode, so replay needs a path even though it never needs a peer.
                    That costs less than it sounds: LMDB is memory-mapped and keripy's temp environment
                    lands under the system temp directory, which is RAM-backed on the platforms heti
                    targets, so measured here an environment costs about as much as the replay it hosts
                    (4.8ms against 5.6ms) and no disk is touched. Two consequences, neither a change of
                    direction. heti points its scratch environment at a RAM-backed directory where one
                    exists rather than inheriting whatever TMPDIR happens to name, because on a box
                    where that is a real filesystem the same code would write to disk. And because a
                    fresh environment roughly doubles the cost of a verify, the pure functions take an
                    OPTIONAL caller-supplied one and make their own when none is given, while the
                    Verifier session holds one for its lifetime — so the promise this node makes, that
                    the pure entry takes nothing but evidence the caller already holds, survives as
                    stated. Rejected making the environment a required parameter, which would have paid
                    for the honesty of the signature with the ergonomics the split exists to provide.

                Evidence is one endorsed, genus-pinned segment per source, not a blob beside a sidecar = decision:
                  id: 4ixjgb
                  why: >
                    Evidence is raw CESR rather than a parsed proof set, which the adversarial panel
                    defended as firmly as this tree chose it (reviews/2026-08-06-anchored-contract).
                    Two things about its SHAPE do not follow from that choice and were got wrong first.
                    ONE, PROVENANCE NEEDS NO UNSIGNED SIDECAR. The tempting argument for one is that
                    CESR cannot say who handed the material over. KERI defines exactly that: an
                    ENDORSEMENT is a non-controller, non-witness signature attached to a key event whose
                    attachment MUST include at least the AID of the endorser, and the spec names a
                    Watcher replaying events as its motivating case (kswg-keri-specification
                    spec/spec-body.md:1275). So provenance adopts that form. The unsigned sidecar was not
                    merely weak, it was load-bearing on a verdict: Agreement is computed from it, so one
                    adversary authoring three Source records manufactured a three-source quorum over a
                    single self-consistent branch while every byte still verified — which breaks
                    @nh3txp's own rule that a verdict carries only what heti verified. Consequence, and
                    the fail-closed line: an endorsement is what makes a source COUNT. Unendorsed
                    material still verifies, being the same bytes, but contributes no source to
                    Agreement and cannot meet a threshold. Rejected trusting an unsigned assertion and
                    marking it unverified in the verdict, which leaves the count itself unearned.
                    SECOND, THE SHAPE COULD NOT DO PROVENANCE'S JOB. One concatenated blob beside a flat
                    tuple binds no source to any item, and CESR is self-framing with no delimiters, so
                    the join between two sources' replays is invisible by construction: the question
                    omission detection exists to ask — which source failed to supply the rotation at
                    sn 5 — is unanswerable without re-parsing and unanswerable even after it. Evidence is
                    therefore SEGMENTED: one self-contained, individually parseable stream per source,
                    each carrying that source's endorsement. Chose segmentation over binding each Source
                    to the event SAIDs it accounted for, which also restores attribution but leaves heti
                    asserting a segmentation the bytes cannot confirm; a per-source stream is exactly
                    what a third party re-verifies, so the exact-re-verification property @nh3txp bought
                    now holds per source rather than only in aggregate. It is also the shape incremental
                    gathering and deduplication need, which a single blob forecloses.
                    EVERY SEGMENT CARRIES THE KERI/ACDC GENUS-VERSION CODE. keripy's messagize defaults
                    genusify=False and no call site in the fork passes True, so a replay is ungenused,
                    while the consumer's count-code table is a parser-instance default and is never
                    derived from the message body. The tables reassign meaning across the v1/v2 boundary
                    — '-A' is ControllerIdxSigs in v1 and GenericGroup in v2 — so a v1 replay fed to a
                    v2-defaulted parser drops the controller signatures SILENTLY and processes the event
                    unauthenticated, rather than rejecting on a code it can see. Publishing a byte-level
                    contract for third-party re-verification without pinning the genus would ship that
                    ambiguity to every consumer, and through heti.testing's fixtures to imbu and other consumers.
                    fn LEAVES THE CROSS-SOURCE SURFACE. The spec states that events in different copies
                    of the same KEL may carry different fn because they were first seen in a different
                    order (spec-body.md:1798), so ranking sources by it is meaningless; keripy's own
                    diffState compares the sequence number and the digest, never fn. It remains
                    available within a segment as what it is, a local acceptance ordinal.
                    Tradeoff: a heavier Evidence type; heti must genusify what it gathers because keripy
                    will not do it; and a watcher that does not endorse cannot be counted at all, which
                    is a real interop cost against watchers deployed today and may make thresholds
                    unmeetable before the ecosystem catches up.
                  children:

                    An endorsement is owed by a relayed segment, not by one heti observed itself = decision:
                      id: hba6o7
                      why: >
                        An endorsement is what makes a RELAYED source count, and the distinction matters
                        in the case a flat rule overlooks and would break. v1 ships the IN-PROCESS
                        watcher posture, where heti queries witnesses directly, and the keystore-free
                        consume half (@r5w4np) holds no AID and no keys — so nothing on that path can
                        endorse anything, and read literally the parent made v1's only shipping watcher
                        uncountable and a threshold of one unmeetable.
                        The distinction it missed is FIRST-HAND versus RELAYED. Where heti observed the
                        delivery itself — it opened the connection, it asked, it saw what came back —
                        attribution is heti's own observation and needs no signature to be trustworthy;
                        signing it would be heti attesting to itself. Where a segment is relayed, cached,
                        or assembled by another party, someone else is asserting who supplied what, and
                        that assertion is exactly what @4ixjgb refused to take unsigned. So a segment
                        counts when its provenance is first-hand OR carries an endorsement that verifies,
                        and does not count when it is relayed and unendorsed. Rejected treating witness
                        receipts as the substitute in the first-hand case, which is the obvious move and
                        is wrong: a receipt attests the EVENT, not the delivery, and anyone may replay a
                        receipted event, so receipts would count a relayer as a source in its own right.
                        WHO MAY SET IT. heti's own gather marks what it observed; a caller must not, and
                        the docs say so. Chose that over refusing to trust the flag on the pure path,
                        which is the stricter-looking option and is theatre: a caller can construct any
                        dataclass it likes, and a Python object boundary is not a trust boundary, so the
                        strictness would buy nothing while making the pure path useless for evidence heti
                        itself gathered. The fail-closed rule that matters applies where input really is
                        untrusted — anything off a wire is relayed, and must endorse.
                        Consequence for the port: InProcessWatcher's segments are first-hand, RemoteWatcher's
                        are relayed and must endorse. That is what @4ixjgb's tradeoff line was reaching for
                        and mis-stated as applying to every watcher. Tradeoff: "first-hand" is a property of
                        the process that gathered rather than of the bytes, so it does not survive
                        serialization — evidence carried to another process arrives relayed, which is
                        correct but will surprise someone.
                      children:

                        First-hand provenance is all v1 recognises, and that settles Evidence = decision:
                          id: tax6he
                          why: >
                            Closes what @hba6o7 left as a fallback awaiting a format, by deciding it
                            is the rule. Three findings, in the order they landed.
                            THERE WAS NEVER A FORMAT TO PIN. The owed work said the spec does not say
                            which CESR group carries an endorsement. It does: "CESR provides group
                            codes for attaching signature Endorsements for both transferable and
                            non-transferable AIDs with indexed and non-indexed signatures as
                            applicable" (spec-body.md, §Endorsements, at the very line @4ixjgb
                            already cited). Measured too — a receipt carrying a non-transferable
                            couple parses, verifies and files the endorser's AID in keripy's rcts,
                            distinct from the witness receipts in wigs. The gap was in a handoff
                            summary of @4ixjgb, never in @4ixjgb and never in the spec, and the cost
                            of not opening a citation already in hand was four arguments built on
                            air.
                            THE THREAT IS CONFINED TO WHAT IS NOT SEAL-ANCHORED. Concealing a
                            rotation can flip a verdict only where the artifact's validity depends on
                            key state resolved at replay time. For a sealed artifact it cannot: a
                            seal binds data to the key state at the location in the KEL where the
                            seal appears, so "the validity of the endorsement persists in spite of
                            later changes to the key state" (spec-body.md, §Sealing) — and the spec
                            names that persistence as the seal's advantage over a direct endorsement
                            signature. So the case that would justify counting a relayed source is
                            the bare signature over arbitrary data, which is the weakest artifact
                            heti judges, while the artifacts anyone builds on are answered by
                            seal-anchored verification (@vky5rj, tick 2lpy) rather than by counting
                            sources.
                            AND NOTHING IN v1 CONSUMES A RELAYED SEGMENT. The session gathers
                            first-hand from its own watchers, and on the pure path @hba6o7 has
                            already conceded that provenance is whatever the caller constructs,
                            because a Python object boundary is not a trust boundary. The consumer
                            that would need this is RemoteWatcher, which is phase 2 (@w3r5nk), has no
                            stated requirement, and is exactly the persona @r5w4np declines to build
                            a surface for before it is concrete.
                            So v1 recognises first-hand provenance ONLY: a relayed segment verifies,
                            is attributable when it carries an endorsement, and counts toward no
                            threshold. Rejected pinning the form anyway so the kit could build
                            endorse and forge_endorsement operators, which is fixtures for a code
                            path that does not exist. THE FALSIFIER, stated because it is specific:
                            a RemoteWatcher with a real deployment behind it. When it comes, expect
                            the question to arrive attached to the TEL slice rather than to KEL
                            replay, because the omission that threatens a sealed artifact is a
                            withheld REVOCATION, which is the volatile tier's freshness problem
                            (@j5r4mt, tick 5hmx) and not a rotation at all.
                            CONSEQUENCE: EVIDENCE IS SETTLED. @gsjd5k held heti.testing's publication
                            on a property rather than a date — that Evidence had stopped moving — and
                            this is what stops it: nothing further is owed to Segment or Source,
                            because the endorsement they were waiting on is not coming in v1. So the
                            kit publishes, which is the duplication @q4m7tk exists to prevent, no
                            longer deferred. Tradeoff: a consumer who later needs relayed sources to
                            count will find that the shape they count with was decided without them
                            in the room, and reopening it is a breaking change heti will by then be
                            paying full price for.

                A short stream is retryable; only a desynced one is malformed = decision:
                  id: wrhnq3
                  why: >
                    CSR-F3, and the same reviewer's note on E9. The anchored table's first draft mapped
                    any parse failure to e.input.format.evidence.f, on the rationale that malformation is
                    "decidable without any lookup". For truncation it is not: CESR is self-framing, so a
                    stream cut mid-primitive is indistinguishable from one whose remainder has not
                    arrived, and keripy already draws the line — ShortageError means wait for more bytes
                    and is what the streaming parser yields on, while ColdStartError is the fatal case.
                    Under a gather-from-watchers design the remedy for a short segment is more bytes,
                    which is what .r means. So the leaf splits: SHORT raises e.state.missing.kel.r,
                    DESYNCED — bad tritet, unknown code, mis-framed group — keeps
                    e.input.format.evidence.f. Rejected one code for both, which dresses a liveness loss
                    as a soundness verdict: a proxy truncating a watcher's response would have yielded a
                    permanent evidence failure for an AID whose evidence is well-formed at the source,
                    and the kit's truncate operator would have ratified it in the suite.
                    The same correction reaches E9. Evidence about a different AID than the one asked
                    about is not a format error — the stream is well-formed and the wire is innocent. It
                    is a relevance condition and raises e.state.missing.kel.r, because this AID's
                    evidence has not been supplied and supplying it is the remedy. Tradeoff: heti must
                    map keripy's parser exceptions by kind rather than collapsing them, so the mapping is
                    one more thing to keep current with the pinned fork.

                A KEL-less AID is refused too, and abandonment means what the spec means = decision:
                  id: gg5s5j
                  why: >
                    The mirror of @p3w5kq, owed and never built. That node has the ephemeral bundle
                    refuse a TRANSFERABLE AID by name and hand it to the anchored one, because a
                    transferable AID's current key must be established by replaying its KEL. The
                    converse was never written, and measured: handing a non-transferable AID to
                    anchored resolve returns e.state.missing.kel.r — retryable, permanently, for a
                    question no evidence can ever answer, because a non-transferable AID cannot have
                    a rotation and so has no key history to reach. That is precisely the liveness
                    trap @axzxac refused to ship for delegated AIDs, arrived at from the other side,
                    and it fails the same way: illegible rather than unsound. So the anchored bundle
                    refuses by name and points back, symmetrical with the handoff going out. The AID
                    itself decides it — keripy's Prefixer reads transferability off the derivation
                    code — so the refusal costs no replay and lands before one. The code takes the
                    shape @jqffos settled while this was being written: a non-transferable AID is a
                    KIND of identifier, so e.feature.unsupported.aid.nontrans.f sits beside .aid.deleg.f
                    and the ephemeral bundle's .aid.trans.f, and e.feature.unsupported.aid. asks the
                    question all three answer.
                    ABANDONMENT IS A ROTATION'S VERDICT, NOT AN EMPTY LIST'S. Found auditing this
                    tree's own citations against the spec rather than against a summary of it.
                    spec-body.md:340 draws a distinction heti collapsed: an empty next-key list in an
                    INCEPTION means the AID MUST be deemed non-transferable, while an empty list in a
                    ROTATION means it MUST be deemed abandoned. heti computed abandoned as "the
                    next-key list is empty" and would have reported a non-transferable AID's trivial
                    KEL — which spec-body.md:174 expressly permits — as an abandoned identifier,
                    which is a different fact about a different situation and one @tynop7 makes a
                    verifier act on. The fix is @tynop7's own rule applied where heti had not
                    finished applying it: KeyState mirrors keripy's KeyStateRecord field set, and et
                    is a field of that record heti had dropped. Carrying it makes the distinction
                    derivable rather than guessed.
                    WHAT et ACTUALLY IS, corrected 2026-08-12 when the produce half started writing
                    interaction events and could measure it. This node called et "the latest
                    establishment event's type", and it is not — it is the latest event's type of
                    any kind, and after an interaction it reads ixn. The record carries no field
                    holding the establishment event's type at all: ee has a sequence number, a
                    digest and the witness cuts and adds, and no ilk. So heti's field is named
                    latest_ilk, which is what it holds. The abandonment test survives the correction
                    intact, because an empty next-key list can only have been written by an
                    inception or by a rotation and both forbid anything after them — so whenever the
                    question arises the latest event IS the establishment event. It is now spelled
                    "not an inception" rather than "is a rotation", so that a log which somehow
                    carries a later event reads as abandoned rather than as live: fail closed, which
                    is the direction that reports a lost capability rather than hiding one.
                    Rejected computing abandonment only when the AID is transferable, which reaches
                    the same answer today by leaning on the refusal above rather than on the spec,
                    and so would silently misreport again the moment any other path reached
                    _key_state. Tradeoff: one more field on a type @tynop7 already widened once, and
                    a second refusal a caller may meet before learning which door to use.

                v1's consume half refuses delegated AIDs rather than half-verifying them = decision:
                  id: axzxac
                  why: >
                    SKP-F1. Evidence, the Watcher port, gather, KeyState and the whole scenario catalogue
                    are single-AID, while keripy establishes a delegated AID's key state only with the
                    delegator's KEL in hand — it escrows and raises MissingDelegationError otherwise,
                    then checks the delegator's doNotDelegate trait. So a delegated AID, and every KERIA
                    agent AID is one, could only ever reach e.state.pending.escrow.r, permanently,
                    because nothing in gather would ever fetch the delegator's KEL. Nothing unsound
                    ships — it fails closed — but a permanently retryable error is a liveness trap for a
                    caller who believes the code, and illegibility is worse than refusal.
                    So v1 refuses, with e.feature.unsupported.aid.deleg.f, mirroring exactly what
                    @p3w5kq does one bundle down for transferable AIDs: an explicit handoff naming the
                    missing capability, rather than a path that half-works. Chose that over multi-AID
                    evidence in v1 because the alternative is a genuine scope increase — evidence
                    spanning a delegation chain of unbounded depth, a gather that walks it, an Agreement
                    per AID in the chain — and none of it is forced yet. Rejected leaving the escrow
                    behaviour undocumented and calling it deferred, which is how a trap gets shipped.
                    Owed work rather than a position (tick 7oxg): any consumer talking to a KERIA-hosted
                    party will need it. Tradeoff: heti's first anchored release cannot verify a signature
                    from a KERIA agent AID at all, and that is a common shape in the ecosystem today.
                  children:

                    The refusal becomes conditional — heti verifies a chain it was given = decision:
                      nid: 8zy2zrh3
                      why: >
                        The owed work above, taken up. What this node reverses is the BLANKET part of
                        the refusal, not its reasoning: a delegated AID heti cannot complete still
                        gets an explicit refusal rather than a permanently retryable error, because
                        that judgment was right and is the whole reason the trap never shipped. What
                        changes is that "cannot complete" stops being every delegated AID.
                        THE PREMISE THAT EXPIRED. @axzxac reasoned that nothing in gather would ever
                        fetch the delegator's KEL. Measured 2026-08-13 against keripy main, that is
                        false and was false when it was written: OOBIEnd serves a controller OOBI via
                        hab.replay, which begins with db.cloneDelegation — a RECURSIVE walk yielding
                        every delegator's KEL root-first ahead of the subject's own. So a single
                        source's answer already carries the whole chain, and a delegated AID's
                        evidence is a thing heti can simply be handed. What made it look impossible
                        was the ROUTE: heti's watcher asks /query?typ=kel, which serves clonePreIter
                        and omits the chain (tick 5t5x). A wrong endpoint, not a missing capability.
                        SO EVIDENCE DOES NOT CHANGE SHAPE, which is the finding worth having. A
                        Segment is one source's self-contained replay (@4ixjgb) and was never
                        one-AID — nothing in the type says so, and an OOBI-route segment carrying a
                        chain satisfies it exactly as written. Rejected minting a per-AID evidence
                        structure, which would have made the caller assemble what the wire already
                        delivers in one piece, and rejected a parallel "chain" field beside parts,
                        which would let the two disagree about what was supplied.
                        WHAT DOES CHANGE IS THE VERDICT, per @tynop7's rule rather than as an
                        exception to it: a verifier acting on a delegated AID must act on facts about
                        its delegators too — DoNotDelegate, abandonment that forecloses any further
                        delegated rotation, duplicity anywhere above. Those are as evidentiary as the
                        signature check, computed during the same replay, so withholding them would
                        force a consumer to re-parse what heti already walked. The verdict therefore
                        carries the chain's key states, immediate delegator first up to the root, and
                        empty for a root AID. Rejected reporting only the immediate delegator, which
                        is where DND at the root would go unreported.
                        AND SO DOES WHAT A REFUSAL NAMES. Evidence that establishes the subject but
                        not its delegator raises e.state.missing.kel.r naming THE DELEGATOR, read off
                        keripy's partially-delegated escrow rather than guessed. A caller told only
                        that the subject has no key history would go and fetch more of the subject.
                        Duplicity gains the AID it was found in for the same reason: a fork in a
                        delegator's KEL destroys the subject's verifiability, and "duplicity at sn 3"
                        with no AID reads as a fact about the subject. Same code, since it IS-A the
                        same fact in a different place (@jqffos) — a sibling leaf would say otherwise.
                        DEPTH IS BOUNDED BY THE EVIDENCE, not by a number heti picked. The spec sets
                        no limit and keripy's own walk is unbounded, but a pure replay only ever
                        traverses what it was handed, so a chain is as deep as the bytes and no
                        deeper. Rejected a configured maximum depth, which would refuse a lawful
                        identifier for being far from its root — a property of somebody else's
                        deployment that heti has no standing to judge. The gather side is a different
                        question with a different answer, because walking DOES cost something there;
                        it is decided where that walking is built and not here.
                        Tradeoff: every consume-half check that was written per-AID has to become
                        per-chain — rewind, agreement, the fork search — and each is a place the
                        single-AID assumption can survive unnoticed, because the tests that would
                        catch it all pass today.
                      children:

                        A replay drives escrows to a fixed point rather than once = decision:
                          nid: 3gx32zqn
                          why: >
                            Measured 2026-08-13, and it decides whether delegation works at all
                            beyond one level. heti's replay calls Kevery.processEscrows ONCE after
                            parsing. For a two-deep chain — root delegates mid, mid delegates leaf —
                            that establishes root and mid and leaves the leaf permanently escrowed,
                            in EVERY input order, including one root-first blob. Two passes
                            establish all three. The cause is not ordering: keripy's
                            processEscrowPartialDels promotes what its inputs allow on the pass it
                            is running, so a leaf whose delegator was itself promoted during that
                            same pass has to wait for the next one. keripy is written to be driven
                            by a Doer that calls it every tick and so never notices; heti calls it
                            from a pure function and does.
                            So the replay iterates until a pass changes nothing, comparing the
                            established AIDs and their sequence numbers before and after. Chose the
                            state snapshot over counting escrow entries because an escrow can shrink
                            without anything being accepted — a dropped event leaves the escrow too
                            — and "nothing was promoted" is the condition that matters.
                            Termination is the evidence's, not a counter's: every pass that
                            continues has accepted at least one more event from a finite stream, so
                            the loop is bounded by the bytes the caller supplied. Rejected a fixed
                            number of passes, which silently caps the delegation depth heti can
                            verify and would fail a lawful identifier for being deep; rejected a
                            configured maximum for the same reason @8zy2zrh3 rejected one on depth.
                            Nothing unsound shipped before this: an unresolved escrow is a state
                            heti REFUSES from, so the defect was a permanently retryable error on a
                            verifiable identifier — the same liveness trap @axzxac named, reached by
                            a different route, and invisible until something needed two levels.
                            Tradeoff: a pure verify now costs one extra escrow pass in the ordinary
                            single-level case, to prove the fixed point was reached.

                A verdict carries everything heti verified that a verifier must act on = decision:
                  id: tynop7
                  why: >
                    The converse of @nh3txp's rule, and the panel's SEC-F6. "A verdict carries only what
                    heti verified" bounds the result from above; this bounds it from below. KeyState as
                    proposed dropped n (the pre-rotation commitment), nt, c (config traits) and di (the
                    delegator), and at least one of those is a verifier OBLIGATION rather than policy:
                    when the next-key field of a rotation is an empty list "the associated AID MUST be
                    deemed abandoned, and no more key events MUST be allowed in its KEL"
                    (kswg-keri-specification spec/spec-body.md:340, and :174). Abandonment is derived
                    entirely from the KEL heti just replayed, so it is as evidentiary as the signature
                    check, and withholding it hands imbu a policy question that is really an integrity
                    fact. Chose to mirror keripy's own KeyStateRecord field set (src/keri/recording.py:77)
                    because those are the fields a verifier acts on, heti computes every one of them
                    while replaying, and a consumer forced to re-parse the CESR heti has already walked
                    is being made to build the second parse @nh3txp refused to introduce. Rejected adding
                    only n: di and c fail the same way, since without them a caller cannot tell a
                    delegated AID from a root one or see the DoNotDelegate and EstablishmentOnly traits.
                    heti REPORTS abandonment and does not act on it. Refusing to verify a signature
                    against an abandoned AID's last key state would be a policy heti has no seam for
                    (@3pszqp) and would be wrong for the audit case, where an artifact from before the
                    abandonment is exactly what a caller is asking about. Tradeoff: a wider result type,
                    and a field set heti must keep aligned with keripy's as the spec moves.

                verify establishes historical key state; seal-anchored verification comes later = decision:
                  id: vky5rj
                  why: >
                    What temporal addressing establishes, stated precisely, because the loose reading
                    of it claims a property the call does not have (SPC-F1, SPC-F6, SKP-F2, SPC-F2).
                    WHAT THE CALL ESTABLISHES. verify takes data, a signature, evidence and an as_of, and
                    answers whether the signature verifies under the key state at that point in the KEL's
                    own history. It never looks for a seal and no parameter could carry one. That is the
                    right operation and no attacker gains from it: the caller chooses as_of, the
                    fail-closed default is now, and a caller who derives as_of from an artifact's
                    self-asserted date reintroduces exactly the hazard @nh3txp priced when it refused to
                    make that the default. What was wrong is the NAME. Retrograde immunity is a property
                    of ANCHORED artifacts — a seal binds data to the key state at the location in the KEL
                    where the seal appears, so its validity persists across later rotations and the
                    signer cannot choose the position (spec-body.md:1279). heti's verify derives no
                    position; it answers the question the caller poses. So the call establishes
                    HISTORICAL KEY-STATE RESOLUTION, which is real and which the ephemeral bundle cannot
                    do at all, and the tree stops calling it retrograde immunity. A verdict must not
                    out-claim it either: key_state reporting sn 3 says the signature verifies under the
                    keys authoritative at sn 3, never that the artifact dates from there — the same
                    standard that stripped timestamp from EphemeralVerdict.
                    SEAL-ANCHORED VERIFICATION IS ABSENT, NOT BROKEN. It is a real operation heti will
                    need, being how delegation approval and ACDC issuance are checked, and it is deferred
                    to the ACDC/TEL slice where the artifacts that carry seals arrive (tick 2lpy).
                    Rejected adding it to v1 to make the stronger claim true: the claim should be made to
                    match the code rather than the reverse.
                    THE NOTATION, corrected in three places. An int names THE AUTHORITATIVE EVENT at that
                    sequence number after superseding reconciliation, not the first one seen; keripy's
                    superseding rules make that deterministic and stream-order independent, admitting a
                    non-delegated rot at an earlier sn only when kever.lastEst.s < sn <= sno and
                    forbidding rot-supersedes-rot at one sn outright, so the ergonomic address an auditor
                    actually has is safe to keep. Rejected SAID-only addressing, which is unambiguous but
                    makes every caller obtain a digest before asking a question about a sequence number.
                    A str is a qb64 event SAID, and a str that is not one but parses as a datetime raises
                    e.feature.unsupported.addressing.time.f rather than falling through to
                    e.state.missing.kel.r — as_of='2026-03-03T00:00:00Z' is well-typed today, and
                    Source.observed_at teaches in the same module that ISO-8601 instants are str, so the
                    refusal @nh3txp minted would never fire for the form a caller is likeliest to write.
                    None means LATEST IN EVIDENCE, not "now": verification is pure and does no I/O, so it
                    cannot mean now, and under omission the latest event in evidence may be arbitrarily
                    stale with no way to bound it on the pure path. Documenting it as "now" promised a
                    freshness the call cannot deliver.
                    FIRST-SEEN ORDER IS HETI'S, AND IT IS STATED. A pure replay holds no standing
                    first-seen record, so reconciliation order is the order heti processes evidence:
                    segments in the order given (@4ixjgb), events within a segment in stream order.
                    Chose to state it because it was implicit and is security-relevant. Two valid
                    conflicting events at one sn still raise duplicity, so a hostile ordering cannot
                    manufacture a clean verdict when a fork is present in the evidence; a fork ABSENT
                    from the evidence is omission, which pooling defends and ordering never could.
                    Tradeoff: the bundle's headline property is stated more modestly than the design
                    first claimed, and the operation that would justify the stronger claim ships later.

                Agreement states what it compared, and names the independence heti cannot check = decision:
                  id: 3j4skx
                  why: >
                    Two panel findings against @nh3txp's Agreement record (SPC-F5, SEC-F3), answered
                    together because both are about what a source count means.
                    WHAT THE THRESHOLD IS FOR. The record named a threshold without ever saying what the
                    sources must agree ON, and heti holds no standing local state to compare against
                    (@r5w4np keeps the consume half keystore-free), so agreement is purely inter-source
                    and both readings of the silence are wrong. Read as a vote on current key state, a
                    stale majority outvotes the one source carrying a valid rotation and heti returns a
                    verdict under a key that has been rotated away. Read strictly, heti refuses every
                    rotation until the slowest source catches up, an unpriced liveness outage on every
                    propagation window. So the verdict's key state is THE HIGHEST-SN STATE
                    CRYPTOGRAPHICALLY VALID ON ITS OWN EVIDENCE, and the threshold governs confidence
                    about duplicity and omission rather than voting on which state is current. Chose that
                    because a rotation is valid on its own evidence the moment one source supplies it —
                    a KEL is not a ballot, and letting laggards outvote it would invert KERI's rule that
                    validity is established by events rather than by consensus. keripy files the case
                    identically: Adjudicator gates only the "ahead" set on toad and never fails on
                    laggards. Note this also disposes of the missing "ahead" category — with no local
                    baseline there is nothing to be ahead OF, so the highest valid state is the verdict's
                    and everything under it is lagging.
                    WHAT A COUNT DOES NOT MEAN. Three watcher endpoints from one vendor, or three
                    percolating from one upstream, are three sources and one observation; under a
                    controller-partitioned witness set every source answers fully and honestly, the
                    threshold is met, and replay finds nothing wrong. The security parameter is source
                    INDEPENDENCE, which KERI does not enforce and which doctrine says must not be
                    silently assumed. heti cannot check it: independence is a deployment fact no code
                    path can see, and @3pszqp leaves heti no policy seam in which to express one. Chose
                    to record the assumption aloud here and name it in the consumer guide, and to keep
                    Agreement's count a count that never reads as an assurance level. Rejected minting a
                    mechanism — a caller-declared independence flag, or per-source weights — because heti
                    can verify none of it, so it would be precisely the unverified input colouring a
                    verified output that @nh3txp forbids. THAT is the falsifier: if independence ever
                    becomes evidence heti can verify rather than a fact it must assume, this changes.
                    WHAT IT DEFAULTS TO, settled on contact with the code: no sources required. The pure
                    path exists for a caller replaying bytes it already holds — the third party
                    re-verifying from public bytes that @wklziv keeps these functions public for — and
                    that caller has no watcher set and no provenance to offer at all, so requiring an
                    attributable source by default would make the open-loop case (imbu@kp5l4o)
                    impossible to serve. The default declines to make a claim about source agreement
                    rather than weakening verification, which still happens in full; Agreement still
                    reports what it saw. Rejected defaulting to one, which reads stricter and is not:
                    it refuses the very caller the split was built for while defending nothing, since
                    one source is no defence against omission anyway. A session with a watcher set is
                    where a meaningful default lives (@wklziv).
                    Tradeoff: heti publishes a number whose security meaning depends on something heti
                    cannot see, and can only say so in prose.

                Duplicity refuses, and no ordering of the evidence can hide it = decision:
                  id: d6gxvs
                  why: >
                    Two valid conflicting events at one sn raise duplicity, and no ordering of the
                    evidence can hide it — which is what the tree assumed and what, measured against
                    the pinned build, was false until this node. A fork
                    produced a clean verdict at the highest sn, and segment order decided which
                    branch won. keripy's escrowLDEvent ended in self.db.addLde, a Baser method
                    removed when the escrows moved onto subing instances, so every likely-duplicitous
                    event raised AttributeError inside processEvent, which the parser re-raised as a
                    routing error and discarded; db.ldes was never written, by anyone, ever. Fixed
                    upstream-first (WebOfTrust/keripy#1586, PR #1587), carried meanwhile on the
                    fork's bakobo/stack branch. Recorded here rather than only in the fix, because a
                    claim that was true of the design and false of the code is exactly what a
                    verified claim exists to prevent.
                    DUPLICITY IS A REFUSAL. A duplicitous identifier has no key state heti can
                    report: the finding is that the controller has signed two futures, so answering
                    with either would be heti picking one. It raises e.state.conflict.duplicity.f
                    rather than annotating a verdict, by both routes in — a fork inside one segment
                    and a fork assembled from two sources are one fact about the identifier reached
                    two ways. That is @3j4skx's rule that duplicity dominates any agreement count,
                    written as control flow.
                    ORDER INDEPENDENCE IS BOUGHT, NOT ASSUMED. keripy's superseding rules are
                    order-sensitive exactly where it matters: a rot recovering over an ixn at one sn
                    reconciles when the ixn is seen first, and files the ixn as likely duplicitous
                    when the rot is seen first. The same lawful recovery therefore reads as a fork or
                    not depending on which source answered first, and a naive read of the escrow
                    would refuse a controller who had done nothing wrong — the E10-against-E3
                    confusion the test plan warns about, arriving through arrival order rather than
                    through the events. So heti asks keripy twice: a conflict found in the order
                    given is re-tested with the segments reversed, and duplicity is reported only
                    when no ordering reconciles it. The spec supplies both the principle and the
                    obligation this was first justified by keripy's behaviour alone. The principle:
                    different copies of a KEL may assign different first-seen ordinals to the same
                    event, "but consistent copies of the KEL will have the same version of the event
                    at every location", and an event that may not supersede another at the same
                    location "cannot be first seen at all by that KEL" (spec-body.md, §Superseding
                    Recovery). Two acceptance orders are two copies, so asking twice is that
                    criterion applied — heti reports a fork when the copies disagree about which
                    version stands at a location, which is what duplicity is. The obligation is
                    normative rather than inferred: "An honest validator MUST trust when there is no
                    evidence of duplicity and MUST NOT trust when there is any evidence of duplicity
                    unless and until the duplicity has been reconciled" (spec-body.md:53), and an
                    irreconcilable KEL — one where validators cannot universally find the same
                    undisputed trunk — is not trusted (§Reconciliation). Refusing is what the spec
                    requires of a validator, not a posture heti chose. Chose that over comparing the escrowed event's
                    ilk against the accepted one, which is keripy's recovery predicate copied into
                    heti — @4zqk7d's argument against a second implementation of event construction
                    applies to a second interpretation of the superseding rules just as well, and
                    this way keripy stays the only thing that decides what supersedes what. Rejected
                    normalizing the order heti feeds evidence in, which would make heti the author of
                    a reconciliation policy rather than a reader of one, and would have to supersede
                    @vky5rj's stated first-seen order to do it.
                    WHAT AGREEMENT REPORTS. duplicitous names the sources whose segments disagree at
                    the forked sequence number, so a caller sees which supplied which branch rather
                    than only that a fork exists — the field @nh3txp reserved, populated at last. It
                    travels on the raised error, there being no verdict for it to travel on. Chose to
                    keep the field over retiring it as unreachable: the sources are what a caller
                    acts on, being who to stop believing, and a count without names would leave that
                    caller to re-derive them from bytes heti has already walked.
                    Tradeoff: the unhappy path pays a second full replay, which is the right place to
                    spend it; the guarantee is "no ordering heti tried", which is two of them rather
                    than a proof over every permutation; and heti now depends on a keripy fix
                    upstream has not yet taken, so the fork carries it until it does.

                A compound leaf spends the prefix-matching a code exists to offer = decision:
                  id: 2mvzoq
                  why: >
                    A hyphen may spell one name and may never join two levels of a hierarchy, which
                    is a distinction the abbreviation licence "where unambiguous in the domain" does
                    not draw on its own. e.proof.event-sig.f is where that goes wrong: the
                    hyphen joins two levels rather than spelling one name, so the
                    prefix a caller actually wants, "anything wrong with the proof on an EVENT",
                    does not exist to match. A compound leaf is a hierarchy flattened into a token,
                    and flattening it is precisely what spends the property the grammar was chosen
                    for. So the codes are e.proof.event.sig.f and e.proof.event.chain.f, and a
                    caller indifferent to which matches e.proof.event.; e.proof.endorsement.sig.f
                    moves with them. The hyphen keeps the cases it is genuinely for, where it
                    spells one concept's name rather than joining two — but not deleg-aid or
                    time-addressing, which this node cited here and which fail its own test for the
                    same reason watcher-timeout does. A delegated AID IS-A an unsupported kind of
                    AID, and addressing by time IS-A addressing, so both are levels. Like
                    watcher-timeout they are left alone here and owned by the corpus-wide re-mint
                    (@jqffos).
                    CONFORMANT, NOT AN EXCEPTION, as of the same day. error-codes.md now carries
                    both halves of this: a hyphen joins one name while a dot separates levels, and
                    levels are ordered by descending effect on what a recipient does — subject
                    before predicate — with event.sig as a worked example. This node was reasoned
                    out before that landed and arrives at the same place, so it records agreement
                    rather than a local variance, and heti owes the corpus re-mint nothing here.
                    Two consequences worth stating. The competing order, mechanism above instance
                    (e.proof.sig.event.f), is not merely a taste: it would delete the very prefix
                    this node exists to buy. It is also unnecessary, because the other axis is
                    served by a glob rather than by re-nesting — e.proof.*.sig.f gathers every
                    signature failure whatever its subject — so the prefix goes to the axis heti's
                    callers branch on, which is the subject, and nothing is lost. And
                    watcher-timeout, which this node first cited as a legitimate hyphen, is not
                    one: a watcher can fail in more ways than by timing out, so it is a subject with
                    a predicate under it. It is left alone here regardless, being a code heti did
                    not mint in this tranche and one the corpus-wide re-mint owns.
                    TWO LEAVES ONLY BECAUSE HETI CAN TELL THEM APART. Against the previous pin both
                    conditions arrived as bare ValidationError, identical in kind, disp, pre and sn,
                    differing only in message prose keripy documents as unbranchable. Minting a
                    second code would have been minting a code nothing could ever raise, which is
                    the fault tick 5rx5 exists to close rather than to widen. keripy's MisdigestError
                    (WebOfTrust/keripy#1590, carried on bakobo/stack) is what buys the distinction,
                    so the taxonomy grew only after the evidence for it did.
                    E4 AND E5 ARE A SHORTFALL, NOT A PROOF FAILURE. The catalogue expected
                    e.proof.receipt.sig.f for a receipt over the wrong digest and for one from an
                    AID with no standing. Both are wrong, on @wrhnq3's own reasoning: keripy drops a
                    receipt that does not verify, so the event is left short of its declared tally
                    rather than accepted, and another honest witness genuinely settles it. A final
                    code there would dress a liveness loss as a soundness verdict, which is the
                    error that node corrected for truncation. So both raise
                    e.state.pending.witness.r, and what the suite asserts is the property that
                    actually matters — a forged or unstanding receipt never counts toward the tally,
                    so standing is not transferable. e.proof.receipt.sig.f leaves the registry
                    rather than sitting in it unraised. Rejected extending keripy again to report a
                    dropped receipt: the signal would only let heti relabel an outcome that is
                    already correct and already legible.
                    Tradeoff: renaming a code is a wire-contract change, free here only because
                    v0.0.0 has no external consumer and the polished surface is still gated on the
                    first one (@r5w4np) — the same licence @cohnne spent, and the last time it is
                    this cheap. The ephemeral bundle's e.proof.request.sig.f carries the same shape
                    and is left alone by THIS node, because whether it is one obstacle in two
                    contexts with e.proof.sig.f is an open question and answering it was not this
                    node's job. @jqffos repairs its spelling without presuming that answer.
                  children:

                    Every remaining compound leaf is re-minted against the IS-A test = decision:
                      id: jqffos
                      why: >
                        Every compound leaf in the registry, not only the ones a session happened to
                        be minting when the rule was found: ten codes still
                        spelled a hierarchy as one token, so e.input.format.sig. and
                        e.feature.unsupported.aid. gathered nothing. error-codes.md now states the
                        theory the hyphen rule was reaching for — a code is a path in an
                        IS-A tree and a prefix match is instanceof — so the test is no longer
                        grammatical: write a dot only where the child genuinely IS-A the parent.
                        Three of these were argued over for a day and are worth recording. A
                        delegated AID and a transferable one are KINDS of identifier, not AIDs
                        failing for a delegation-shaped reason, and each IS-A an unsupported kind of
                        AID: e.feature.unsupported.aid.deleg.f and .aid.trans.f, so
                        e.feature.unsupported.aid. asks "is this an identifier type I cannot handle
                        here". time-addressing becomes addressing.time and NOT time.addressing:
                        addressing is the genus and wall-clock is the species, which the raise site
                        shows plainly — the hint offers sequence number and event SAID as the
                        alternatives. An earlier pass had it backwards, reading as "time, of the
                        addressing kind". And e.proof.request-sig.f is re-spelled request.sig without
                        answering whether it and e.proof.sig.f are one obstacle in two contexts; the
                        hyphen was settled and the merge is not.
                        covered-comp KEEPS its hyphen. "Covered components" is RFC 9421's own term
                        for what a signature spans, no other kind of component goes missing here, and
                        a level that would gather exactly one leaf buys no query. Recorded as a
                        judgment rather than an omission, since the mechanical check flags it.
                        No deprecation and no successors: heti is 0.0.0 with no external consumer and
                        these codes have never been published, and because a shipped leaf can never
                        gain a child, adding depth later would be a retire-and-replace rather than an
                        extension. The cheap moment is now. Tradeoff: everything holding an old
                        string reads stale, including witness's contract test.
                      children:

                        The produce leaves, and the four judgments that shaped them = decision:
                          nid: 60sgyvuq
                          why: >
                            Applies @jqffos's IS-A test to the produce half's obstacles. Recorded
                            because four of the choices are contestable and the grammar does not
                            decide them on its own.
                            A PASSCODE IS AUTHENTICATION, so a lockbox that will not open under the
                            one you gave raises e.id.invalid.passcode.f. Wrong, empty, and too short
                            are ONE leaf, because from outside they are one fact — this passcode does
                            not open this box — and distinguishing them would tell an attacker which
                            half of the guess was right. The 21-character floor is checked on CREATE
                            only, where it is a real refusal to build something weak; on open it is
                            just a passcode that does not work. Rejected e.grant., which is about
                            delegated authority and not about proving who you are.
                            THE LOCKBOX LIFECYCLE CONFLICTS SHARE A PARENT, so e.state.conflict.lockbox.
                            gathers .exists (create over key material that is already there), .open
                            (a second handle in one process, which @3qsuwul8 forbids) and .closed
                            (a facet used after close). Each IS-A a lockbox in the wrong condition for
                            what was asked, which is the test @jqffos set, and a caller that only
                            wants "the box was not in a state to do that" matches the parent.
                            EVERYTHING WRONG WITH A NAMED WITNESS IS AN INPUT PROBLEM, under
                            e.input.format.witness. — .aid (not a well-formed AID), .trans (a
                            transferable AID cannot witness), .dup (named twice), .absent (cut but
                            not in the set), .overlap (cut and added at once). All five are decidable
                            by inspecting the request alone, which is the standard's own boundary for
                            input, and none of them requires touching the network. Toad is the one
                            exception and is e.input.range.toad.f, because a threshold out of range
                            is a range problem and not a malformed witness. Rejected e.rule. for the
                            transferable case: rule is a norm WE enforce, and non-transferability is
                            KERI's requirement, visible in the prefix code.
                            A DIGEST-CODE MISMATCH ON ROTATION IS e.proof.rotation.digest.f, which is
                            the whole point of tick 6lzy. keripy blames the prior-next threshold when
                            the real cause is that a revealed key did not re-digest to what was
                            committed, so heti checks the digest itself and names it. It is proof
                            rather than state because it is a mechanical check of supplied material
                            against a reference, which is exactly what that descriptor is for — even
                            though the material is heti's own, and in practice this fires when a
                            keystore has drifted from its KEL (@6gd83l6k).
                            Tradeoff: twenty-odd new leaves, every one of which must be raised by a
                            real path or deleted (~5rx5's discipline), and five of them are only
                            reachable by building a lockbox into a state a caller has to work at.

            heti owns the lockbox; no keripy handle crosses the boundary = decision:
              nid: 3qsuwul8
              why: >
                The first structural question the produce half poses, and the one every other produce
                decision rests on. heti OPENS the lockbox and owns its lifetime; a caller never
                receives a keripy Habery, Hab, Keeper or Manager, and never opens one alongside
                heti's. This extends @y3f6nk's no-hio-leak rule to the keystore and is guarded the
                same way, structurally.
                THE REASON IS CORRECTNESS, NOT TRUST, which is what makes it different from @hba6o7's
                ruling that a Python object boundary is not a trust boundary. There, strictness bought
                nothing because a caller can construct any dataclass it likes. Here a caller holding a
                second handle to the same keystore can destroy key material heti is responsible for
                (@6gd83l6k measured it), and heti CAN prevent that by owning the handle. A boundary that
                cannot be enforced is theatre; this one can be.
                ONE ENVIRONMENT PER HOME, NOT PER AID. A keripy Habery is a shared environment — one
                keystore, one event database, one key manager — holding many Habs keyed by prefix, so
                the choice is real: an environment per AID would remove every shared structure and
                make the parallelism @6gd83l6k wants perfect, at the price of turning a home with ten
                AIDs into ten keystores and ten LMDB environments. Chose per home because the core is
                meant to be one movable, backup-able unit (imbu@t5q2nb, @cioa4e) and fragmenting it to
                optimize inception — the rarest operation there is — trades the property a consumer
                depends on for perfection where it is least needed. Rejected per-AID environments on
                that ground alone; the parallelism they buy is recovered almost entirely by locking
                per AID instead (@6gd83l6k).
                WHAT A LOCKBOX IS ON DISK, measured 2026-08-12 rather than assumed: two LMDB
                environments under one root, keri/ks/NAME/ for the keystore and keri/db/NAME/ for the
                event database, four files. The files are not encrypted. Secret VALUES are, under a
                key derived from the passcode, while public keys and AIDs sit in the clear — so
                "encrypted at rest" is true of the secrets and false of the container, and heti's docs
                must say which. Opening with the wrong passcode or none raises AuthError and yields
                nothing, which is the right shape and is inherited rather than built.
                Tradeoff: a caller who needs something heti has not wrapped must wait for heti to wrap
                it, and heti owns a surface that will grow every time keripy offers something useful.
                That is the price of being able to make any promise about key material at all.
              children:

                Produce serializes per AID, and per environment only where keripy forces it = decision:
                  nid: 6gd83l6k
                  why: >
                    @vpttan gave every public entry a thread-safety contract and measured the consume
                    half's failure: 24 threads sharing one database return STALE key state and raise
                    nothing. The produce half's failure is worse in kind, and was measured the same
                    way rather than reasoned from that one.
                    MEASURED 2026-08-12. Four threads each calling rotate() five times on one AID,
                    thirty trials against the pinned fork: the keystore ends out of sync with the KEL
                    in 17 of 30, and in EVERY one of those the party can never rotate again. It can
                    still sign, so nothing looks wrong from outside — the private key for the KEL's
                    current key survives while the key state the manager holds has moved elsewhere. Of
                    twenty requested rotations at most six land. A plain lock around the call fixes it
                    completely: sn 20, in sync, thirty trials out of thirty.
                    THAT FAILURE SHAPE DECIDES THE CONTRACT. A verifier returning stale key state is a
                    wrong answer; a party that cannot rotate has lost rotation authority, which is the
                    one thing pre-rotation exists to protect and the one loss KERI calls unrecoverable.
                    It is also silent, and it fails while continuing to look healthy, which the org's
                    fail-closed principle forbids twice over.
                    THE GRANULARITY IS PER AID, because key states do not interact: each AID has its
                    own KEL, its own key state, its own rotation history, so operating on one is
                    logically independent of operating on another and the parallelism should be nearly
                    perfect. keripy breaks that independence in exactly two places, both verified
                    rather than assumed. Manager.incept reads and increments self.pidx, a plain
                    attribute on the environment-wide key manager, so two inceptions race on a
                    read-modify-write. And one Kevery serves every hab in the environment, with a
                    single shared cues deck and db.kevers/db.prefixes as environment-wide dicts. So
                    mutators — incept, rotate, interact — take a per-AID lock, and inception
                    additionally takes an environment-wide one. Rejected a single environment-wide lock
                    for everything, which is correct and throws away the parallelism the domain
                    actually has.
                    LMDB'S GUARANTEES DO NOT REACH THIS, and it is worth saying because they look like
                    they should. LMDB is single-writer, many-reader, memory-mapped and crash-consistent
                    on disk, and none of that engages: nothing on disk is corrupt after the race. The
                    disagreement is between two Python-level structures, the manager's stored key state
                    and the in-memory key state, so a database-level discipline cannot see it.
                    Tradeoff: heti carries an invariant keripy does not, so every produce operation
                    added later must ask which lock it takes, and getting that wrong destroys an
                    identity rather than returning a wrong answer.

                  children:
                    Concurrent anchors on one AID coalesce into the next event = decision:
                      nid: 69ln7vtw
                      why: >-
                        Extends @6gd83l6k from 'never corrupt' to 'never lose and never idle'. Decided with Daniel Hardman 2026-10-15 in the concurrency-design interview (keri-adoption design/concurrency-design/interview.md; measurements in probe/RESULTS.md beside it). MEASURED: eight callers anchoring five times each on one witnessed facet wrote five or six events and every call returned success (tick 6ajo), because a caller that finds ANOTHER caller's event short of toad takes @0jqunqv7's own-retry branch in _settle_prior and returns without writing its seals; imbu sees the same bug as its tick 2btw. Also measured: one facet anchoring 1 seal per event ran at 4.5 seals/s and 1,000 seals per event at 2,214 seals/s, because an AID's KEL is a sequential log whose natural rate is one event per witness round trip. THE RULE. While an AID's latest event is being receipted, further anchor requests for that AID queue; when it settles, one leader writes a single interaction event carrying every queued seal in arrival order, each caller's own seals contiguous and in the order it gave them, and every caller awaits that event's receipts and sees its outcome. A queue past a stated per-event cap splits across consecutive events. A rotation is never coalesced with seals and never reordered ahead of seals queued before it. Seals are mixed in arrival order and never grouped by caller or ceremony on purpose: co-location in one event is public, so a batch made only of one citizen's copies would link copies KERI-007 wants unlinkable, while a mixed batch widens the anonymity set over today's adjacency leak (tick 6zxo). THE INTENT this serves: a home's throughput comes from filling each event, not from multiplying AIDs; more AIDs (including DID-trait delegates, tick 5glt) are the second lever, kept open, not the first. REJECTED callers batching for themselves with heti staying one call, one event: it pushes a queue into every consumer and leaves 6ajo's trap for the next one. REJECTED a per-issuer lock in imbu as the fix: safe but serial, so imbu's async routes would all queue behind one witness round trip each. REJECTED pipelining an event before its predecessor reaches toad, which breaks @0wrjurj0's rule that an event short of toad has not occurred. DEFERRED a Merkle-root seal over the batch (tick 6xun's idea): it would hide which seals share an event, but a stock keripy verifier cannot follow a TEL anchored through a root. Tradeoff: a caller's latency now includes waiting for the event ahead of it, and one caller's seal failing the shape check must be refused before it joins a batch, or it would fail everyone's.

                      children:
                        A local write of an anchor's event is announced to in-process callbacks, which can never change an outcome = decision:
                          nid: 8zd6zygg
                          why: >-
                            Asked for by imbu's async-operations work (plan keri-adoption, item imbu-async), 2026-10-16: imbu must timestamp the moment an anchor's interaction event is written and signed locally, separately from the moment it reaches toad, and since @69ln7vtw a caller cannot infer that moment, because its seals may ride an event a different caller's leader wrote while it waited. THE SEAM. Lockbox.on_anchor(callback=...), keyword-only like every public produce method (X8, docs/anchored-api.md §1), registers a callback and returns a zero-argument, idempotent unsubscribe. Every interaction event an OwnFacet writes passes through OwnFacet._write_interaction, the coalescing leader's batches and the unwitnessed path alike, and so do issue, revoke, incept_registry and anchor, which all anchor through it; there heti captures, under the per-AID lock and immediately after hab.interact returns, one frozen Anchored(aid, sn, said, seals, at): at is timezone-aware UTC, said the event's SAID, seals the seals as written into the event. Each callback is handed its own copies of the seals, so no callback can change heti's state or what the next callback sees. An identifier with an external signer (@0kzj6lfu) is announced the same way: its event is written under the per-AID lock inside external.interact, and its facts are read back from the KEL by the sn that call returns, with no await in between, so the notice names exactly the event written even if another thread has since written the next one. Callbacks run synchronously on the writer's thread, in registration order, after the per-AID lock is released and before witnessing starts. Capture is under the lock so the facts name the event that was written even when another thread writes the next one an instant later; dispatch is outside it so a slow callback stretches no critical section, and a callback that reads key state or anchors on another facet holds nothing it could invert. Rejected dispatching under the lock: the RLock spares a same-thread re-entry, but every other thread's mutator on that AID would wait on the observer. AN OBSERVER CANNOT CHANGE AN OUTCOME: an exception a callback raises is logged on heti's logger and swallowed, and the remaining callbacks still run. That includes every BaseException but KeyboardInterrupt and SystemExit, among them asyncio.CancelledError and GeneratorExit, and an exception raised while closing a coroutine a callback returned (land hostile pass 2): a synchronous callback is never the target of its task's cancellation, which arrives at an await, so one raised from inside a callback is the callback's failure and letting it through would turn a written event into a failed call whose retry writes a second (land hostile pass 1). KeyboardInterrupt and SystemExit still propagate, being the process's, not the observer's. A callback must be a plain function: a coroutine function, or an object whose __call__ is one, is refused at registration with TypeError, and a coroutine a plain function returns anyway is closed and logged, because awaiting it would make the writer wait on the observer and dropping it silently would look like delivery. Rejected scheduling it as a task: it would outlive the call, which is a loop running between calls (@5y3q6g25). REJECTED a read model, a first-seen time on KelEvent: it answers 'when was sn written' but imbu holds a seal, not an sn, so it would need a KEL walk to find the event carrying a given seal, and the moment it records would be the store's rather than the write's. REJECTED a per-verb callback argument threaded through issue, revoke, incept_registry and anchor: four signatures grow, a registry verb that anchors twice needs a rule about which call hears which event, and a coalesced event written by one caller's leader would have to call back into the other callers' arguments. HOW THIS DIFFERS FROM THE CALLBACK @8vhr5458 REFUSED for delegation: that one would have been the delegation's transport, coupling heti to how a request reaches a delegator; this one carries nothing anywhere, is a notification inside one process, and has no effect on what heti does or returns. Nothing runs between calls, still (@5y3q6g25): a notification fires only inside a write a caller asked for. OUT OF SCOPE: establishment events (inception, rotation, abandonment), whose timing imbu does not ask about; a GroupFacet's interaction events, which grouping.py builds and folds across members and which no single member's write completes; and a retry that finds its seals already written (@0jqunqv7), which writes nothing and so notifies nothing. Tradeoff: a notification is not durable. A process that dies between the write and the callback, or one that registers after the write, never hears of it, so the KEL stays the record and the notification is only a clock reading taken at the right instant; and every callback's cost is paid on the anchoring caller's path, so callbacks must be cheap.

                          children:
                            An issuance says when its credential was constructed and when its registry update was made = decision:
                              nid: 3ec64md4
                              why: >-
                                Asked for by imbu (session imbu-stamps, brief from keri-bench's bench-ctx, approved by Daniel Hardman as Q-RH68, 2026-11-19): keri-bench measures one issuer's time per credential as accepted -> anchored -> witnessed -> published, and at the per-issuer ceiling nearly all of it sits in accepted -> anchored, which nothing can split because imbu stamps nothing in between. The bench's vocabulary names two milestones there: constructed, the ACDC body exists, and registry_updated, the TEL event committing it exists. Both moments happen inside Registry._issue_blinded, so only heti can read the clock at them. THE SHAPE: Issuance carries two more strings, constructed and updated, in the RFC 3339 form keripy's nowIso8601 writes (UTC, microseconds), which is also the form imbu stamps milestones in. constructed is read once the ACDC is built and has passed its schema check, the point at which heti has decided to commit to it; validation counts as construction because an issuer that cannot validate its credential has not made one it will issue. updated is the dt heti writes into the blinded update itself, so it is the TEL event's own claim about when it was made, not a second clock reading beside it. THE ORDER IS FORCED, not chosen: the blinder commits to the ACDC's SAID, so blinding (keripy's argon2 stretch) cannot precede constructed, and the update carries the blinder, so it cannot follow updated. Also between them: sealing the salt to a known issuee's keys, and _settle_prior, which AWAITS any earlier act of this facet still short of toad, so constructed -> updated is not pure CPU when acts overlap. Both precede the KEL anchor. An Issuance heti did not build in this call (a retained credential recovered after an interruption, a group issuance, a direct issuance) leaves both empty, because there is no moment to report and inventing one would be a lie a timing consumer cannot detect. REJECTED an announcer like on_anchor (@8zd6zygg): that exists because a coalesced event is written by another caller's leader, so the caller cannot see the moment; these two moments belong to the issuing call alone, and its caller is the one waiting for the return. REJECTED leaving imbu to parse the update's dt out of chain: it covers updated but not constructed, and it would make imbu read CESR it otherwise never touches. Tradeoff: the times are reported only on return, so an issue that fails or is interrupted after constructing reports neither. Both are wall-clock readings, as every milestone imbu stamps is, so a clock stepped backwards between them reports updated before constructed; they are reported as read rather than clamped, because updated is the event's own dt and clamping constructed to it would report a moment that did not happen (hostile pass on heti#73).
                    A home scales up by being cheap per event and out by being many, never by pinning a core = decision:
                      nid: 5y3q6g25
                      why: >-
                        Decided with Daniel Hardman 2026-10-15 in the concurrency-design interview (keri-adoption design/concurrency-design/interview.md; measurements in probe/RESULTS.md beside it). Daniel's challenge, accepted: LMDB allows one writer and many readers, so the limit is not LMDB. MEASURED, one lockbox, unwitnessed, one AID and event loop per thread: 1 thread 366 anchors/s, 2 threads 262, 4 threads 216, 8 threads 260, about one core in every case, every KEL correct. The cap is CPython's GIL (enabled in the 3.14 build heti runs on) over keripy's mostly pure-Python per-event work. So threads are SUPPORTED, since the per-AID locks are threading locks, and their job is to keep blocking work off the event loop (LMDB commits, which fsync per write transaction; a blocking HSM SDK), not to add CPU. Cores come from running more homes. Daniel's constraint: one core per home is a ceiling, not a reservation; ten idle homes and one busy one must be able to share a core. MEASURED: an open lockbox idle for 20 s used 0.4 ms of CPU at 140 MB RSS, so idle homes cost memory, not CPU, and anything heti adds must keep it so: nothing polls while nothing is in flight. REJECTED a receipting subprocess per home, which doubles processes and adds an IPC protocol to fix a CPU cost that is mostly a leak (tick 5h3j). DEFERRED free-threaded Python, the only way one home uses several cores: lmdb and hio would need free-threaded support, keripy's shared objects (Kevery cues, the habs map) an audit, and the hio bridge is not safe to drive from several threads today. Tradeoff: a single busy home is capped at one core, so a deployment needing more from one issuer AID must wait for coalescing to fill events or shard across DID-trait delegates.

                      children:
                        ? An issue's blinder is derived on a small bounded pool of threads, before the issue checks any state, so argon2 neither stalls the loop nor runs unbounded = decision
                        : nid: 8nxxzgxj
                          why: >-
                            Decided by Daniel Hardman 2026-11-19 (imbu Q-RV5F, option b, after option a, @2tr6lhe0). keripy's Blinder.blind is argon2id at keripy's low tier, about 0.25 s of CPU and 64 MiB per call (imbu .ignored/issuance-cpu-profile-2026-11.md), and _issue_blinded ran it synchronously on the event loop, so every issuance stalled every other coroutine of the home for a quarter second and one issuer could never use more than the loop's core for it. argon2 releases the GIL (pysodium calls libsodium through ctypes; measured four blinds at 0.96 s in sequence and 0.37 s on four threads), so a thread buys real parallelism here, which @5y3q6g25's measurement of keripy's pure-Python work does not contradict. WHERE: the blinder depends only on the registry's salt, sn 1, the credential's SAID and the issued state, all known once the credential is built and validated, so it is derived right after that and BEFORE _settle_prior, the reconcile, the drain and the emptiness check. The await therefore opens no window between a state check and what the issue keeps; a caller cancelled during it has kept nothing. It is still a window on the issuer itself, which may be abandoned, lose approval, or have its lockbox closed while the blinder is derived, so issue's own checks run again after its last await (the blind, and settling any prior act, which was already a window before this node), the last moment before anything is kept (hostile pass on heti#75 and a deepseek read of its fix). A forked child inherits the pool object but none of its threads, so the pool is dropped in the child by an at-fork hook and made again on first use. The pool's queue is not bounded: a queued job holds a few short strings, the 64 MiB is held only while a job runs, and the caller's own coroutine exists whether or not it is queued, so bounding the queue would bound nothing that grows. HOW MANY: one process-wide ThreadPoolExecutor of BLIND_WORKERS = 4 threads, created lazily, whose threads sit blocked on its queue and cost no CPU while idle, so an idle home still costs memory and not CPU (@5y3q6g25). Four bounds argon2's memory at 256 MiB in flight and lets one busy home use about four cores for blinding without one home taking a whole box; rejected asyncio.to_thread on the default executor, which allows min(32, cores + 4) at once, about 2 GiB of argon2 on a large box. OUT OF SCOPE: revoke and churn (blinded_act) derive a blinder at an sn read from the registry's head, so awaiting there would let two acts on one registry build on the same head; they stay synchronous until a per-registry lock exists, and they are rare against issuance. A group's issuance (grouping.py) and the grant-side derivation of updates no held blinder answers (@2tr6lhe0) also stay where they are. Tradeoff: CPU per credential is unchanged; what changes is that concurrent issuances on one issuer stop serializing on argon2, and the loop answers other requests while a credential is being blinded.
                    Minting an AID with the DID config trait must stay possible = constraint:
                      nid: 02tr3l2v
                      why: >-
                        Decided with Daniel Hardman 2026-10-15 in the concurrency-design interview (keri-adoption design/concurrency-design/interview.md; measurements in probe/RESULTS.md beside it). Daniel: heti itself would never use the Delegate-Is-Delegator trait, but imbu might be configured to, and the concurrency design must not preclude it. DID delegates are how one issuer identity gets several KELs to anchor on in parallel. Nothing in @69ln7vtw or @5y3q6g25 depends on an AID being undelegated, and coalescing helps here too, since a delegator can approve many delegations in one event. Building it is tick 5glt, not on the 2026-11-17 summit path. Relates to tick 22il: keripy defines DID and enforces it nowhere.

                ? An AID with an external signer is a SignifyHab, whose events heti builds, signs outside every lock, and submits under the per-AID lock = decision
                : nid: 0kzj6lfu
                  why: >-
                    Decided with Daniel Hardman 2026-10-15 in the concurrency-design interview (keri-adoption design/concurrency-design/interview.md; measurements in probe/RESULTS.md beside it). WHY THE SEAM IS IN HETI: imbu never touches keripy, so every signature imbu causes happens inside a heti call (an event, a rotation, sign_response, issue_signed); the seam cannot sit anywhere else without imbu bypassing heti. WHY THIS SHAPE: keripy's Hab.interact builds, signs and stores in one synchronous call with Manager.sign inside, so an awaited signer that takes seconds (an off-box HSM) or minutes (a human, as with signify) cannot sit in the middle of it without freezing the home's event loop. Studied how KERIA solves it (WebOfTrust/keria 928ce26, signify-ts dc9d6cb): KERIA never waits on a signer. signify-ts builds the event from key state it read, signs it, and posts event plus sigs (signify-ts src/keri/app/aiding.ts:358-389); KERIA hands them to keripy's SignifyHab, whose sign always raises and whose incept, rotate and interact take pre-built, pre-signed serders (keria src/keria/app/aiding.py:1184-1217). SignifyHab exists at heti's frozen pin (habbing.py:3225, interact at :3406), so heti adopts it with no pin move and without re-implementing Hab: for an external-signer AID heti builds the event as signify-ts does, awaits the signer holding no lock, then submits under the per-AID lock and refuses if the sequence number moved meanwhile. Software-keystore AIDs keep today's path unchanged, so a fast on-box HSM costs nothing extra. FULL KEY LIFECYCLE IN V1 (Daniel): the signer generates the next keys and heti commits only to their digests; rotation asks the signer to promote them. A sign-only v1 would have let every key exist in software once, which would make 'HSM support' false. CONSEQUENCES: blinding stops deriving from a private key in the keystore (blinding.py:115) for these AIDs, using a salt instead or refusing with a coded error, never falling back to an exported key; @7eg285mu's recovery-code sealing of next keys does not apply to them, since the signer holds the next keys. RESPONSE SIGNING (Daniel): start simple, responses carry the external signer's signature; a software-held response AID delegated by the issuer, KERIA's agent-AID pattern (keria agenting.py:387, authing.py:179-191), is imbu tick 3qcs, conditional on evidence. KERI cannot bind an extra key to the issuer AID, so it would have to be a separate delegated AID. Tradeoff: with a slow signer an AID's rate becomes one event per signing time plus witness round trip, because the next event chains on this one's digest; @69ln7vtw is what keeps that usable.

                  children:
                    An external signer is four awaited operations on plain values, one key per identifier in v1 = decision:
                      nid: 5t0f8uuy
                      why: >-
                        Builds @0kzj6lfu (heti-signer, 2026-10-15; worker's choices made while Daniel slept, flagged in the done report). THE SHAPE: incept() makes a current key and a next key and returns the current public key and the next key's DIGEST; rotate(current, last=False) promotes the next key and makes a new one (or none, for abandon), and only while its current key is still current, refusing otherwise; keys() reports the same pair, or None before incept; sign(data) returns raw signature bytes. Plain str and bytes, because an HSM speaks raw signatures and a keripy Siger handed across the seam would make every signer depend on keripy's pin. heti never sees a next public key until rotation reveals it, which is the point of pre-rotation. heti VERIFIES every signature against the key it expects before submitting, so a signer that returns garbage yields a coded refusal rather than an event keripy might escrow. ONE KEY per identifier, threshold 1, because a single HSM key is the expected deployment and multi-key thresholds double the reconcile cases; a multi-key signer is a later extension of the same four operations, not a different seam. A SIGNER IS BOUND PER SESSION, not persisted: mint(signer=) binds it and attach_signer() rebinds after a reopen, checking its keys against the KEL, because what reaches an HSM (a PKCS#11 slot, a network address, credentials) is the deployment's to configure and a lockbox that stored it would be a second place holding HSM credentials. A deadline is per binding and absent by default, since a human signer may take minutes; a missed deadline produces no event. RECONCILE: a rotation whose signer promoted but whose event never landed is recognized on retry (the signer's current key hashes to the KEL's committed digest) and finished without promoting again, so a crash between the two never strands an identifier. ROTATE IS A COMPARE-AND-SWAP (land hostile pass 1, 2026-10-16): heti cannot serialize a signer it does not own, and a deadline abandons heti's wait but not a remote HSM's work, so two rotations that read the same state (concurrent callers, or a retry racing a promotion a timeout hid) would each promote, leaving the signer two keys past the KEL's commitment for good. Naming the key being replaced makes the signer refuse the second; that caller gets a retryable refusal and its retry finds the signer one rotation ahead and finishes from there. Every key report the signer returns is checked for shape (SignerKeys, a transferable public key, a digest or None) and a wrong one is a coded refusal. REJECTED a signer that returns keripy objects (couples every HSM driver to the pin). REJECTED storing signer configuration in the lockbox (a second credential store). REJECTED multi-key in v1 (no buyer is asking, and it multiplies the states a reconcile must recognize). Tradeoff: an orphaned key is possible when incept succeeds in the signer and the inception never lands; the signer, not heti, owns its cleanup.

                    Software-keystore identifiers do not pass through the signer interface = decision:
                      nid: 9pd5q4u5
                      why: >-
                        Builds @0kzj6lfu (heti-signer, 2026-10-15). The heti-signer brief asked for a 'default keripy-backed implementation' of the interface with no behaviour change. Read literally, every AID would sign through an awaited interface, which forces every software AID onto the build, await, submit path and changes the timing, the locking and the failure modes of every existing caller. @0kzj6lfu already settled that software AIDs keep today's path, so the keripy-backed implementation heti ships is SoftwareSigner, an in-memory external signer built on keripy's own Salter and Signer, deterministic from a salt and a key index so a test or the bench can reopen it. It is a reference external signer, not the default for every AID. REJECTED wrapping Manager.sign behind the interface for every AID: it changes the timing of every software AID to buy nothing an on-box key needs. Tradeoff: two signing paths exist, and a verb that works on one must be checked on the other; the test that every signing verb refuses or works on an external facet is what keeps them honest.

                    The reference signer models an HSM as latency per operation and a rate cap shared by concurrent callers = decision:
                      nid: 5dmsz9h5
                      why: >-
                        Builds @0kzj6lfu for KERI-006's sensitivity curves (bench-design Q5: end-to-end throughput and latency against X ms per signature and Y signatures per second). ThrottledSigner wraps any signer. Each operation (sign, and key generation too, per concurrency-design Q4) waits until a start is allowed (starts at least 1/rate apart), claims it, and then waits out the latency. A start is claimed when the operation starts rather than reserved when it begins waiting, so an operation a caller's deadline cancels while it waits delays nobody after it (reserving ahead let a thousand abandoned waiters push the next real start a thousand slots out; land hostile pass 1). Claiming is synchronous and holds nothing across an await, so concurrent signatures overlap their latency the way requests to a networked HSM do, while their starts never exceed the cap. The cap belongs to the device rather than to a key, so the schedule lives in an HsmProfile that several ThrottledSigners may share: a home whose issuer identifiers all sign on one HSM is capped in total, as it would be. The clock and the sleep are injected so tests run in virtual time. REJECTED a lock around the inner signer: it would serialize latency as well as rate, modelling an HSM with one outstanding request, which is the pessimistic case rather than the general one; the bench can still get that case by setting latency to 1/rate. REJECTED monkeypatching keripy's Manager.sign for the bench (Daniel, bench-design Q5).

                    ? The external signer covers the key history, raw signing, and the IPEX acts and response signatures an issuer or verifier makes; every other signing verb refuses by name until it gets an awaited form = decision
                    : nid: 57vqcqh6
                      why: >-
                        Builds @0kzj6lfu (heti-signer, 2026-10-15; scope widened 2026-10-20 by Daniel's yes on Q-W3KR, tick ~47g6). An external-signer facet can mint, anchor (so issue and revoke, which anchor through it), rotate, abandon, publish, sign raw bytes through sign_async, grant through grant_async, answer through sign_response_async, and admit. That is every signature imbu makes as an issuer (anchor, grant, response) and as a relying party (a signed request SAID, admit), so the KERI-006 issuance census (one ixn, one grant, one response per issuance) puts all three signatures on the HSM, as the brief's 'answers carry the external signer's signature' asked. grant and sign_response are synchronous, and callers rely on that, so each gains an awaited sibling, as sign did, rather than changing shape: for a keystore facet the sibling is exactly the synchronous verb, and for an external one it builds the same message, awaits the signer holding no lock, verifies the signature against the current key, and refuses with e.state.conflict.kel.moved.r if an establishment event moved the key while it waited, since a signature by a key the KEL has rotated away from would not verify against current state. admit is already awaited, so it takes the external path inside, with no new verb. The exn is built by the same code either way and only the signature differs; for admit heti builds it with keripy's ipexing builder against a stand-in that signs nothing, then signs the body itself, because the builder stamps the time and cannot be run twice to the same bytes. An admit of a grant that asks for an anchored admit (a.ax) is refused for an external facet, since keripy's builder would write that anchor synchronously through the keystore; heti's own grants never ask for one. fiki.sign_response asks a synchronous key, so sign_response_async runs it twice with created pinned: once with a key that records the signature base and signs nothing, then, after the signer answers, with a key that returns that signature and refuses any other base. fiki stays the one place the RFC 9421 base is built. REJECTED adding an awaited signing path to fiki: it is a separate library with its own vectors, and the two-pass form needs nothing from it. Still refused with e.feature.unsupported.external-signer.f naming the act: sign, sign_request, issue_signed, spurn, admit_offline, courier envelopes and group membership, as follow-ups under tick ~62oe; keripy's SignifyHab.sign raising underneath is the backstop, since no private key exists in the keystore to fall back to. Issuee-side blinding (blinding.opened, which decrypts a sealed salt with a current private key) stays refused, so an external facet that admits a grant carrying a sealed salt for it refuses that admit rather than keeping a credential it cannot read; issuer-side salt storage is untouched, because it encrypts under the lockbox's passcode. @7eg285mu's recovery code is refused alongside a signer at mint, since it seals next keys the signer holds. A delegated external AID is refused at mint (its inception is a dip that waits on approval, a second path not needed for the bench; lifted 2026-10-30 by @02wuqkny). Concurrent anchors on one external AID: on a witnessed AID @69ln7vtw coalesces them, so one signature carries the batch; on an unwitnessed one, which takes no turn, the anchor whose sequence number moved while it was signing refuses with e.state.conflict.kel.moved.r, never losing its seals silently. Tradeoff: imbu must call the awaited siblings to get any of this; until it does, an imbu issuer on an external signer still refuses at grant and response. Widened 2026-10-20 when heti#62 met utah/next (plan imbu-donation, heti-utah-sync): exchange (@27crntey) signs through the facet's keys as grant does, so it gains exchange_async on the same pattern, and the synchronous exchange refuses an external facet by name; grant_async takes prior= because grant does, carried by the one builder both signing paths share. imbu's Overture receipts and status reports are therefore signed on the HSM too.

                    ? A delegated identifier may keep its keys on an external signer; heti builds its dip and drt and the ceremony is unchanged = decision
                    : nid: 02wuqkny
                      why: >-
                        Builds @0kzj6lfu (heti-delegated-hsm, plan imbu-donation, 2026-10-30) and lifts the one refusal @57vqcqh6 made for the bench's sake. Daniel approved imbu's delegated issuers (imbu @8r48hwf3, Q-ZAJA, R-HF7E) on the condition that its issuers stay behind an HSM, and heti refused exactly that combination at mint with e.feature.unsupported.external-signer.f. MEASURED FIRST, 2026-10-30, by a probe patch against utah/next 190c4c6 (two lockboxes, two real witnesses, toad 2): keripy's SignifyHab.incept adds the prefix to the habery's prefixes before it processes the event, so locallyOwned short-circuits validateDelegation for a heti-built dip exactly as it does for the keystore path's, and the facet exists with approved=False. The whole ceremony then ran unchanged: request, approve, accept, sign_async, a rotation that came out as a drt and went back to approved=False, a second approval, an anchor; and separately a delegator whose own keys an external signer holds approved a delegatee. THE CHANGE IS IN EVENT SHAPE ONLY. For a delegated external identifier heti builds the inception with the delegator's prefix, so it is a dip, and builds every rotation of an identifier whose key state names a delegator as a drt (abandonment included, since it is a rotation). THE SIGNER PROTOCOL DOES NOT CHANGE: the four operations of @5t0f8uuy know nothing about delegation and need not, because delegation is a fact about the event, which heti builds, and not about the key, which the signer holds; an HSM driver written for a root identifier serves a delegated one unchanged. REJECTED a delegation-aware signer operation or a separate mint verb, each of which would make every HSM driver or every caller learn a second shape for one field in the event. THE CEREMONY CARRIES NO KEY. approval_request is the delegatee's KEL, signed by the signer's current key, and approve verifies those signatures with the replay it already owns (@9uedl5cg), so the delegator learns public keys and digests and nothing more. accept signs nothing: it absorbs the delegator's KEL, finds the seal, pins keripy's authorizer event seal and drives the delegatee's own witnessing, so it works with no signer attached at all, including after a reopen before attach_signer; only the verbs that sign afterwards need the signer rebound, and attach_signer's check (in step with the KEL, or one rotation ahead) does not care whether the latest establishment event is approved. PRE-ROTATION IS WHAT IT ALREADY WAS: the dip commits to the signer's next-key digest, heti never sees the next public key until the drt reveals it, and the delegator seals a drt whose new key heti learned only from the signer. Delegation adds the protection the spec names on top (spec-body.md:1687): a thief holding the HSM's next key still cannot rotate the issuer without inducing the delegator to seal. A DELEGATOR MAY ITSELF BE EXTERNAL: approve seals through OwnFacet.anchor, which @57vqcqh6 already carries to the signer, so a root held on its own HSM approves with no further change. A MULTISIG GROUP CANNOT BE A DELEGATOR, and that is true with or without an HSM: GroupFacet has no approve and no general anchor proposal, only issuance, revocation and grant proposals, so the delegator half of @8vhr5458 exists for a single-signature OwnFacet alone (tick ~7k4a); and an external-signer member cannot join a group at all yet (~62oe). Unchanged too: a delegator and a delegatee in one lockbox still cannot complete a ceremony (~6luf); imbu's root lives in its own home, so it does not meet that. ACCEPT REFUSES A DELEGATOR THAT FORBIDS DELEGATION (hostile pass on heti#70, 2026-10-30): keripy's locallyOwned short-circuit means the delegatee's own lockbox never applies the rule a validator MUST apply, dropping a delegated event whose delegator carries DND (@9uedl5cg), so a seal written by such a delegator by any means other than heti's approve would make approved true on a facet no verifier will establish. accept therefore refuses with e.state.conflict.delegation-forbidden.f when the delegator's key state carries DND, on both signing paths, since the gap is the locallyOwned short-circuit and not the signer. The same test sits in approved itself, so an approval a lockbox recorded before this rule existed stops counting too (fix-diff pass on heti#70). AND mint checks that delegator= is a canonical, transferable identifier prefix (a non-transferable one can never write the seal) before it asks an external signer for keys, because the signer's incept cannot be undone and a malformed argument would otherwise spend a signer that a corrected retry then refuses as already holding keys. Tradeoff: the signer promotes its next key before the delegator decides on the drt that reveals it, so a drt the delegator refuses (an unsafe witness change under @9uedl5cg, say) leaves the delegatee unapproved with its signer already a rotation on and every signing verb refused; the keystore path has the same shape, and the way out is a superseding rotation, which heti does not build for a delegatee on either path.

                heti checks where the store actually landed, because hio will not refuse a path = decision:
                  nid: 4ee64h25
                  why: >
                    @3qsuwul8 says heti owns the lockbox and its location. It turns out the library
                    underneath does not agree, and found this out the hard way rather than by
                    reading.
                    MEASURED 2026-08-12. hio's Filer.remake wraps its makedirs in a try, and the
                    handler is `except OSError: # use alt instead should always succeed` — it
                    rewrites the path to ~/.keri and carries on. So habbing.Habery NEVER refuses an
                    unusable path. Asked for a lockbox under a read-only directory it returns a
                    perfectly working lockbox at ~/.keri/db/lockbox, with real key material in it,
                    and says nothing. The plan's P10 row — refuse, surfacing the OS cause — is
                    therefore not something heti can get by letting keripy try.
                    IT IS WORSE THAN A WRONG LOCATION. The relocated store is half-built, so its
                    version key is never written, and every LATER lockbox on that machine fails with
                    "Database migrations must be run" until somebody deletes a directory they never
                    knew was created. One failing test poisoned this box for the rest of the session
                    and cost twenty minutes of looking in the wrong place.
                    SO HETI MAKES THE DIRECTORIES ITSELF, which does two jobs with one syscall.
                    Daniel's suggestion, and better than the os.access pre-check this node first
                    carried. It PROVES the location works by doing the actual thing rather than
                    asking whether it would be allowed — a permission bit is not a read-only mount,
                    a full disk, an ACL or an NFS squash, and mkdir knows about all of them, which
                    the test demonstrates on a home that is perfectly writable and has a FILE where
                    keri/ should be. And it REMOVES hio's creation path altogether, because
                    Filer.remake only calls makedirs when the path does not already exist: a path
                    that is already there is a path it cannot move. The refusal then carries the
                    operating system's own words, which is what the plan's P10 row asked for.
                    Rejected creating a probe file and deleting it again, the other form of the same
                    idea: it proves the same fact and then hands the creation back to the library
                    that gets it wrong. Leaving the directories in place is strictly stronger for
                    the same cost.
                    AND HETI STILL CHECKS WHERE THE STORE LANDED, because "hio will not reach its
                    fallback" is a claim about somebody else's library. Filer has a SECOND fallback,
                    on an access check for a path that already exists, so the creation path is not
                    the only door. hio's fallback is pointed INSIDE the home for the duration of the
                    open, so a relocation can only land somewhere the caller already owns; heti then
                    compares the two store paths against the two it asked for, removes what was
                    left, and refuses. Rejected deleting under ~/.keri, which is where the stray
                    would otherwise be: heti did not create that directory and cleaning up in it is
                    not heti's business. Rejected trusting the pre-creation alone, which is the same
                    mistake in a new place — the check that matters is where the bytes went.
                    REJECTED LETTING HIO PLACE THE STORE AND MOVING IT AFTERWARDS, the other
                    candidate. Three reasons, in order of weight. Key material would already have
                    been WRITTEN to a location nobody chose — possibly a different mount, a
                    different backup regime, different permissions — and a move across filesystems
                    copies before it deletes, so the original bytes survive on media the owner never
                    consented to. The LMDB environment is open at that point, and moving files out
                    from under it means close, move, reopen, where the reopen runs the same fallback
                    logic again. And it would normalise the failure: a caller who asked for a
                    read-only path would silently get a working lockbox, which is the exact
                    behaviour this node exists to refuse. A relocation is a refusal, not a chore.
                    Tradeoff: heti mutates three keripy class attributes for the duration of an
                    open, under a module lock, which ages badly if hio reorganises Filer. The check
                    on the resulting paths is what makes that safe to get wrong: if the redirect
                    stops working, the open fails closed.

                  children:
                    A lockbox refuses a home on a network filesystem, because LMDB forbids one = decision:
                      nid: 50ccwdj4
                      why: >-
                        Tick 2ci6. LMDB's own documentation forbids what heti never checked: "Do not use LMDB databases on remote filesystems, even between processes on the same host. This breaks flock() on some OSes, possibly memory map sync, and certainly sync between programs on different hosts." A lockbox is two LMDB environments holding key material, and @4ee64h25 already proves heti can write where it was asked; writable is not the same as safe for LMDB, so that proof does not cover this. SO A LOCKBOX REFUSES A HOME ON A NETWORK FILESYSTEM, at create, at open and at restore (which writes the same three stores, so it asks before staging a byte; Copilot on #54), with e.env.filesystem.remote.f, a child of e.env.filesystem.f so a caller that matches the filesystem prefix already catches it. The question is asked, for each of the two store directories, of the nearest directory that already exists, and before heti makes anything: a mount point is a directory that is already there, so one inside the home is still seen, and a refusal leaves nothing behind for a later create to trip over as a lockbox that already exists. ON LINUX THE KERNEL IS ASKED DIRECTLY, by statfs(2) through ctypes, and its f_type is matched against the magic numbers of the network and cluster filesystems: NFS, SMB, CIFS and SMB2, 9p (which is also how WSL reaches a Windows drive), Ceph, AFS, Coda, OCFS2, GFS2, Lustre and NCP. Rejected os.statvfs, which carries no filesystem type at all. Rejected parsing /proc/self/mountinfo: it needs the longest mount-point prefix of a resolved path, its own escaping, and care over bind mounts, all to reconstruct an answer statfs gives about the path itself. FUSE IS REFUSED WHOLESALE, because statfs reports one magic number for every FUSE filesystem and cannot tell sshfs or rclone from gocryptfs, and whether a FUSE filesystem honours the locks LMDB takes is up to its daemon. Tradeoff accepted: a person whose home directory is an encrypted FUSE overlay is refused even though their disk is local, and is told why. REJECTED AN ALLOWLIST OF LOCAL FILESYSTEMS, which would fail closed on everything unnamed and so refuse bcachefs, ZFS or the next new one where there is no hazard at all. The denylist fails open on a network filesystem nobody listed, which is the price of not refusing local disks heti has never heard of; it is accepted and named. ON macOS THE KERNEL SAYS IT IN ONE BIT: statfs's f_flags carries MNT_LOCAL, so no list is needed. That binding is exercised in the suite only through a stand-in libc, because the suite runs on Linux; the struct offsets are from the 64-bit-inode layout and have not been run on a Mac. WHERE NO PROBE EXISTS, OR THE PROBE ITSELF FAILS, THE LOCKBOX IS REFUSED, with e.env.filesystem.unverified.f. Rejected warning and carrying on: the library has no warning channel a caller is obliged to read, and a warning that a key store may silently desynchronise is the soft failure @43hnyugr says a repo that fails closed everywhere else must not have. The cost is small in practice, since heti does not import on Windows at all (@43hnyugr) and the platforms left are ones nobody runs it on. Scope: the lockbox only, which means all three LMDB environments it opens: the key store, the event database, and the registry store under keri/acdc/reg, which codex's hostile pass on #54 found unasked. The nearest existing directory is found by os.stat, climbing only on absence: Path.exists() reads an EIO as absence, which would climb past an existing network mount and ask about its local parent, so any other error is the probe failing and refuses as unverified. The KERI 1.x holder home is also LMDB and is left to its own tick.

                A backup is one encrypted archive, and a restore re-resolves what it cannot carry = decision:
                  nid: 0sp4ygs0
                  why: >-
                    One home is one movable unit (@3qsuwul8), so a backup could have been 'copy the folder'. Daniel ruled 2026-08-16 for a single AES-256 zip instead, and the reason is not convenience: a lockbox encrypts secret VALUES under the passcode but leaves AIDs, aliases and contacts in the clear (measured, this.i:812), so a plain copy publishes the whole correlation map — every identifier a party holds and everyone it knows — to anyone who finds the file, while the keys stay safe and the privacy is gone. Encrypting the archive protects the thing the store itself does not. The passcode of the lockbox is the default key, so there is one secret to lose rather than two, and a different one may be chosen deliberately. Zip with AES-256 over a libsodium-sealed tarball: a person can confirm a backup exists and is theirs with ordinary tools, which matters for an artifact whose whole purpose is to be trusted years later when heti may not be at hand; the cost is one dependency, since Python's zipfile cannot write AES. RESTORE IS NOT A PURE INVERSE, and the surface must say so. This node first claimed that endpoints designated in an inception event are not carried, citing @6rhk39t8's tradeoff line that a caller restoring from backup must re-resolve them. FALSIFIED 2026-08-16 BY MEASUREMENT, and the correction was hand-edited into this why (the i CLI is add-only, so a wrong premise cannot be amended by the tool): the archive is the whole home, a witness's loc-scheme reply is signed by that witness and lives in the event database, so the addresses DO travel and a restored identifier publishes to its own witnesses with nothing resolved first. @6rhk39t8's reasoning was sound and its scope was narrower than the sentence I built on: heti will not seed an endpoint from the controller's own designation, because that would be unsigned by the witness it names — which says nothing about a signed reply already in the store. What an archive genuinely cannot carry is CURRENCY. It holds addresses as of the instant it was made and cannot know which have since moved, and a witness that moved is indistinguishable from one that did not until somebody asks. So restore reports what may have gone stale rather than what is missing, which is the true thing and the same obligation: a restore that stayed silent would hand back a party that believes it can reach witnesses it may not. Deferred: an export format for the divided posture, where a lockbox lives encrypted on a server and is decrypted at the edge. Nothing in the tree decides that posture yet, and designing its wire format inside a backup commission would be deciding it by accident.
                  children:
                    A restore refuses where permission bits do not decide who may read a file = decision:
                      nid: 6u09gqsv
                      why: >-
                        Tick 2h34. _match_mode gives a restored file the permission bits its archive recorded, with os.chmod, and its docstring says why: Python's own extraction would otherwise hand back a keystore readable by everyone on the machine. On Windows os.chmod honours the read-only bit and nothing else, so the same call would leave the restored keystore exactly as readable as the directory it landed in, while the docstring promised the opposite. A promise that holds on one platform and silently fails on another is the soft failure @43hnyugr names. SO A RESTORE REFUSES, BEFORE IT OPENS THE ARCHIVE, ON A PLATFORM WHERE PERMISSION BITS ARE NOT WHAT DECIDES WHO MAY READ A FILE, with e.feature.unsupported.permissions.f. The probe is os.name == "posix": where it holds, the mode bits are the access check and the existing promise is kept as written; where it does not, nothing is unpacked, so no key material is ever written somewhere it cannot be kept private. A POSIX PLATFORM IS NOT A POSIX FILESYSTEM: Linux FAT reports a chmod as done and keeps nothing (codex's hostile pass on #54). So each restored file's mode is read back after the chmod, on the staged copy, which sits beside the destination and so on its filesystem, and a mode not kept refuses with e.feature.unsupported.permissions.filesystem.f, a child of the platform refusal, before anything moves into place. Rejected probing the filesystem by type, which would need a table of filesystems that keep modes and would be wrong about every mount option that changes the answer; reading the mode back asks the only question that matters. REJECTED SETTING AN OWNER-ONLY ACL ON WINDOWS, by icacls or the Win32 security API. heti does not import on Windows at all, because it imports fcntl (@43hnyugr), so that code could never run. It would be a security promise written for a platform nobody can test it on, and the details are exactly the kind that go wrong unseen: removing inherited entries, naming the restoring user's SID, and covering the directories as well as the files. The refusal is the honest state until the revisit-when on @43hnyugr fires, and an ACL implementation can replace it then without changing anything a POSIX caller sees. REJECTED CORRECTING ONLY THE DOCSTRING, which would make the promise true by withdrawing it and leave the loosening in place. Tradeoff: the refusal cannot be reached today, because heti will not import where it applies, so it is defence in depth. It exists so that the day heti does import on Windows, a restore refuses rather than quietly publishing a keystore.

                A group identifier is a shared identifier of mine, and its ceremony is symmetric = decision:
                  nid: 7eqlgph8
                  why: >-
                    Daniel adjudicated 2026-08-16 that when several people jointly control one identifier it is one of MY identifiers that I happen to share, not a separate entity I participate in. It appears among my own identifiers, marked jointly controlled, and the other members are contacts. This matches where the bytes actually live — keripy keeps the group hab in each member's own store — and how vLEI QARs already speak of the QVI AID as theirs. COIA keeps it honest, since a group's alias is not a reflexive me-as- one. THE CEREMONY IS SYMMETRIC, which follows from a fact about KERI rather than a preference: a group identifier is the SAID of its inception event and that event is a pure function of the configuration, so every member holding the same configuration derives the same identifier and the same event, and only the signatures differ. There is therefore no cryptographic lead. heti models the ceremony as circulate a CONFIGURATION, return a SIGNATURE, assemble locally — the same propose/review/join/assemble shape for inception, rotation, registry inception, issuance and revocation. Rejected the lead-and-join asymmetry kli exposes: it is an artifact of one member running a blocking script first, it forces a role choice nothing verifies, and vlei-qvi's own documentation warns that choosing wrong wastes the ceremony. Rejected also making resume a distinct verb, because assembling again with whatever signatures are now in hand IS resuming, which is what removes kli's multisig continue entirely.
                  children:
                    What waits is readable; what carries it is optional = decision:
                      nid: 3k0l2kdk
                      why: >-
                        Daniel asked for both, 2026-08-16, and they are separable in a way that matters. THE PENDING VIEW IS A READ MODEL over the escrows keripy already keeps — the partially-signed group escrow, the delegation escrow, the partial-witness escrow — and it needs no transport and no background loop to exist. It names, per event in flight, which identifier it belongs to, what kind of act it is, how many signatures are missing and from whom, and whether the next move is mine or somebody else's. That last distinction is the point: a person opening a wallet wants to know who they are blocking. It is built heti-wide rather than multisig-only, because an unapproved delegated identifier is the same shape of fact. Its absence is why kli blocks with 'leave this script running' instead of showing a queue. THE COURIER IS OPTIONAL, off by default, started explicitly, and moves the same canonical artifacts the manual path produces; anything reachable only through it would be a design error, and the pending view must never depend on it. This qualifies @8vhr5458 without disturbing it: that node refused to COMMIT heti to mailbox infrastructure and a background loop for a step whose transport is the deployment's business, and an opt-in adapter over artifacts that remain primary commits nobody to anything. What it does not license is a scheduler for the ceremony's own logic — escrows are still driven to a fixed point synchronously, per @3gx32zqn, whether or not a courier is running. Rejected building the courier first and letting the pending view fall out of what it tracks: that is exactly how the loop becomes the only way to see state.
                      children:
                        The courier is a transport adapter, and every act is a call the caller made = decision:
                          nid: 2lgh9zx2
                          why: >-
                            Discharges the second half of @3k0l2kdk, which promised an optional courier and left its shape open. MEASURED FIRST, 2026-08-17, because @8vhr5458 refused keripy's whole delivery stack and the question was whether a courier could exist without importing it back. IT CAN, AND WITHOUT keripy's SCHEDULER. A witness stood up by indirecting.setupWitness serves both directions over plain HTTP: sending is a POST of the forwarding exn to the recipient's witness at '/', and receiving is a POST of a query with route mbx to the same '/', which the witness answers as text/event-stream and fills from the mailbox (indirecting.py:926, QryRpyMailboxIterable). Both are ordinary HTTP requests, which heti already makes with httpx for OOBI resolution, so the courier borrows nothing from keripy's Poster, WitnessInquisitor, Anchorer or Doer. Rejected StreamPoster despite its not being a DoDoer: its deliver() returns doers, so driving it means running a Doist, which is the scheduler wearing a smaller name. THE COURIER IS A TRANSPORT ADAPTER AND NOT A SCHEDULER. Every act it performs is a call the caller made: nothing polls, nothing runs between calls, and closing a lockbox stops nothing because nothing was started. "Off by default, started explicitly" therefore means the courier is a thing the caller constructs and drives, not a thread that idles — a lockbox that is merely opened has contacted nobody. THE BYTES ARE THE SAME BYTES. What the courier puts on the wire is exactly what the manual path writes to a file, and what it takes off the wire is exactly what the manual path reads, because both are the ceremony artifacts @0zv3wt9w already fixed. That is what makes the courier optional rather than privileged: anything reachable only through it would be a design error, and the pending view must never depend on it — which is enforced structurally, since pending() reads the store and has no path to any transport at all. Rejected making the courier the way ceremonies complete, which is how kli ends up telling a person to leave a script running. Rejected also a courier that retries or schedules on the caller's behalf: a failed delivery is a fact the caller must see, and a courier that hides it becomes the loop @8vhr5458 refused, one convenience at a time. TRADEOFF: a caller using the courier still drives the ceremony step by step, so the courier removes the copying and not the deciding. It also inherits the SSE stream's shape from keripy — a long-lived response with a timeout and retry lines — so a read needs an explicit bound and an explicit close, and a courier that blocked until something arrived would be a loop by another route. The blind-fetch exposure the OOBI path already carries (tick 26cy, discharged by @7kp370s5) extends here: a courier POSTs to a witness address taken from somebody else's key state, so the same host restriction that tick asks for governs both, and one seam should serve them.
                          children:
                            The courier PUTs to send and POSTs to fetch, in one request per witness = decision:
                              nid: 9mk4530e
                              why: >-
                                Corrects a detail of @2lgh9zx2, which recorded sending as a POST of the forwarding exn. It is a PUT, and the difference is not cosmetic. Measured 2026-08-18 while building: keripy's HttpEnd.on_put extends the witness's parser stream with the request body VERBATIM, while on_post rebuilds the message from a JSON body plus a CESR-ATTACHMENT header and discards whatever preceded it. Verbatim is what lets heti's genus pin survive the hop, and it keeps the whole attachment stream out of an HTTP header, where a large artifact would eventually not fit. Reading has no such choice, because only on_post answers a mailbox query as an event stream — so the courier PUTs to send and POSTs to fetch, which reads as an inconsistency until one knows that the two endpoints do genuinely different things to what they are given. Everything the earlier node measured stands: it is still plain HTTP to a witness, still no Poster, no WitnessInquisitor, no Anchorer, no Doer. A SEND IS ONE REQUEST PER WITNESS, NOT TWO, which is the second correction. @2lgh9zx2 anticipated carrying the sender's key history ahead of the envelope, because a witness that has never seen the sender escrows the message and answers 204 while delivering nothing. That is true and remains necessary, but the key history and the envelope travel as ONE genus-pinned stream rather than as two requests. Measured against a witness that had never seen the sender, the one-request form delivers exactly one message where the two-request form delivers two — the escrowed first attempt being promoted the moment the key history lands, so the recipient sees a duplicate. Harmless, since a signature already on file adds nothing to a tally, but a courier that delivers twice for structural reasons would be a thing somebody later has to explain. It also costs no extra branch, which matters under a coverage gate that forbids a branch nothing exercises.
                            An empty mailbox plus a clock heti can prove is wrong is a refusal, not an empty mailbox = decision:
                              nid: 5s6ch03u
                              why: >-
                                Answers @2lgh9zx2's silence about time, opened by the KRAM reading of 2026-09-01 (tick 6tlv). THE CONSTRAINT, WHICH HETI DID NOT CHOOSE: KRAM already governs heti's outbound traffic. The mailbox query is a v2 qry, keripy's parser routes every v2 qry/rpy/exn/xip/pro/bar through Kevery.processMsg into Kramer.intake, and indirecting.setupWitness builds its Kevery with enableKram=True. THERE ARE TWO GATES AND THEY BELONG TO DIFFERENT PEOPLE, which is worth stating precisely because a loose reading of it makes heti sound responsible for a default it does not hold. enableKram is a constructor argument deciding only whether a Kramer is BUILT (core/eventing.py:4176); Kramer.__init__ then reads kram.enabled out of the HJSON config it was handed and defaults it False (core/kraming.py:114), deciding whether the Kramer built does anything at all, since intake returns the message untouched when it is off. heti never opens the first gate for itself -- its own Keverys (consume/resolve.py:189, produce/lockbox.py:1448) take the constructor default and construct no Kramer -- and that is right for as long as nothing in heti listens, because there is no unsolicited non-key-event message for a timeliness cache to protect. The second gate is a config file, and for a witness heti merely talks to it is that operator's file: heti can neither set it nor see it. For the demo's own in-process witnesses heti writes the config itself (demo/witnesses.py:139, tests/produce/witnesses.py:240) and writes no kram key, so there the inertness is heti's own choice rather than keripy's default doing the work. Upstream cannot ship it on regardless: _populateCtyp installs no cache types (core/kraming.py:203), so enabling KRAM without a caches block makes _fetchCacheType raise on every non-key-event message. When it is on, kramit drops any message whose dt falls outside the RECEIVER's window, and heti stamps from the local clock -- so a skewed host reads an empty tuple from every fetch, for ever, which is exactly what @2lgh9zx2 taught the courier to call ordinary: nothing waiting is the normal state of a ceremony that is somebody else's move. The design that makes the courier honest about waiting is the design that hides this particular fault, and that is the tension being resolved. THREE ALTERNATIVES REJECTED. (1) Raise on any measured skew, on both send and fetch. Rejected because KRAM is off everywhere today, so heti would refuse traffic that demonstrably works, on a hypothesis -- breaking a working path to guard a future one. (2) Report skew as a field on the result and let the caller judge, which is the posture @3pszqp takes about policy. Rejected because there is no policy question here: a clock this far out is a fault about THIS host, not a matter of taste, and handing it back as a field means the ordinary caller -- who reads an empty tuple as an empty mailbox, correctly, everywhere else -- never looks. (3) Read the clock separately, by a second request or an NTP call. Rejected because it adds an I/O act nobody asked for and buys nothing: the answer is already inside the response heti is holding, since hio's WSGI Responder stamps a Date header on every reply. WHAT WAS CHOSEN, and the two decisions inside it. FIRST, THE CHECK FIRES ONLY ON AN EMPTY ANSWER. A fetch that returned artifacts demonstrably passed the receiver's window, so heti says nothing and cannot break it; the empty answer is precisely the outcome that is ambiguous, and converting exactly that one is the whole of the change. SECOND, ONLY PROVABLE SKEW COUNTS. An HTTP date is second-granular and is stamped somewhere inside the round trip, so comparing instants would make ordinary latency and quantization look like clock error. The check compares intervals instead -- the second the header names against the bracket the request was in flight for -- and reports only the gap that must exist under every reading, zero whenever they overlap. That is what lets the bound be as tight as the whitepaper's default short window without a false positive; a bound loosened to survive quantization would no longer catch the skew that actually bites. TRADEOFFS ACCEPTED. The bound is heti's reading of somebody else's configuration and cannot be anything better, so it is a per-call parameter exactly as bound, cap and limit already are. The clock measured is the witness's, which is the right receiver for a qry and the wrong one for an artifact riding onward to a counterparty, whose clock heti never sees. And the send path is left unchecked on purpose: its /fwd body is v1, and the parser routes only v2 into Kramer, so there is no KRAM exposure there to warn about -- an exemption by accident of encoding rather than by design, which is why tick 6tlv carries the trigger to re-measure if specialExchange ever gains a v2 form.
                    A configuration pins everything the group identifier derives from = decision:
                      nid: 8se38kck
                      why: >-
                        Daniel adjudicated 2026-08-17. A group identifier is the SAID of its inception event, so it is a pure function of the bytes that event serializes — which is what makes the ceremony symmetric (@7eqlgph8). Measured against the pinned fork 2026-08-17 rather than assumed: makeGroupHab builds the group's keys through extractMerfersMigers (habbing.py:694), which reads kevers[mid].verfers[0] — each member's CURRENT signing key, taken from its latest establishment event — iterating smids in order. THE CONFIGURATION MUST THEREFORE PIN EVERYTHING THE IDENTIFIER DERIVES FROM, not merely the policy a person would recognise. It carries an ORDERED roster and, for each member, the establishment event whose key is being committed, by sequence number and digest. review and assemble refuse a configuration whose members have moved off what it pinned. Rejected leaving key state unpinned and letting assembly discover the divergence: a member who rotates between propose and assemble causes every other member to derive a DIFFERENT group identifier, and the only symptom is a signature that fails to verify against an event nobody can name. Refusing by name at review reports the same fact where it can still be acted on, and is what fail-closed means here. Rejected an override that assembles against current key state anyway, because that path is the silent fork wearing a switch. ORDER IS PART OF THE PIN, not a presentation detail, since merfers is built by iterating smids and the same members in a different order derive a different identifier. THRESHOLDS ARE M-OF-N AND FLAT WEIGHTS, NOT NESTED CLAUSES. keripy's Tholder accepts an unweighted numeric string, a flat list of fractions, or nested lists of fractions and weight maps; the nested forms express configurations like three-of-five of one group plus two-of-seven of another, and Daniel scoped that sophistication out. Flat weights are kept, because they are not sophistication: vlei-qvi's own QVI group config (scripts/aid-incept.json:16) uses ["1/2","1/2"], which is a two-of-two written as weights, and since the identifier is the SAID of the event, a heti that wrote "2" where that group wrote ["1/2","1/2"] would derive a different identifier and could not join a real vLEI group at all. Supporting them is pass-through to Tholder plus validation, so refusing them would forfeit the motivating use case to save nothing. A MEMBER MUST HAVE EXACTLY ONE CURRENT SIGNING KEY, which keripy enforces by raising ConfigurationError (habbing.py:722) and heti restates as its own coded refusal, so a group cannot be a member of a group and nested multisig is refused by name rather than leaking a keripy exception (tick 3a6o). Tradeoff: any member's rotation staleness-invalidates a configuration already in circulation, which must then be re-proposed. That cost is real and it is the right one, since the alternative is deriving an identifier the proposer never reviewed.
                      children:
                        The proposal is keripy's own message, and the roster is canonical outbound = decision:
                          nid: 0zv3wt9w
                          why: >-
                            Refines @8se38kck, which ruled that a configuration must pin everything the group identifier derives from but named the mechanism as a roster plus each member's establishment event by sequence number and digest. Reading the pinned fork on 2026-08-17 showed keripy already defines exactly that artifact, so heti adopts it rather than inventing a second one. THE PROPOSAL IS keripy's /multisig/icp EXCHANGE MESSAGE, built by multisigInceptExn (grouping.py:316). It carries gid, the derived group identifier; smids and rmids as ORDERED rosters; delegator when there is one; and the inception event itself embedded with its CESR attachments, endorsed by the proposer. That embedded event pins key state MORE directly than a digest reference would, because it carries the members' actual public keys and next-key digests — the very material the identifier derives from — so drift is detected by comparing a member's current key against the one the proposal committed, with no second lookup. It also supplies what @8se38kck's mechanism could not: the smids roster names the members in the same order as the event's key list, which is what lets review say who the members ARE rather than only which keys signed. Rejected inventing a JSON configuration in vlei-qvi's style: it would be a second format for the same facts, heti would have to defend it, and it would break @3k0l2kdk's requirement that an optional courier move THE SAME bytes the manual path produces — keripy's exn is already a mailbox payload, so the manual path writes to a file what the courier would put on the wire, and neither is privileged. THE ROSTER IS CANONICAL ON THE WAY OUT AND FAITHFUL ON THE WAY IN. Daniel asked 2026-08-17 whether the roster could be pinned in lexicographic order of the AIDs, and it can, when heti is the proposer: sorting makes the identifier a pure function of the member SET plus policy rather than of who proposed first, so two members independently proposing the same group derive the same identifier instead of forking, which completes the symmetry @7eqlgph8 claims rather than merely asserting it. But review, join and assemble honour the order the artifact carries, because a group incepted through kli has whatever order its proposer chose, smids travels as an ordered list, and re-sorting on receipt would derive a different identifier than the group heti is trying to join — reintroducing the silent fork @8se38kck exists to close. WEIGHTS SORT WITH THEIR MEMBERS, since a weighted threshold binds by index, so ["1/2","1/4","1/4"] against members [B,A,C] means something different once sorted; members and weights are reordered as pairs. Equal weights hide this and unequal weights would silently reassign voting power. Tradeoff: heti's proposals will not match the member order a human typed, so a person comparing heti's proposal against a kli-produced one sees the same group with its roster rearranged, and the display has to make clear that order is derived rather than chosen.
                          children:
                            A TEL proposal carries the event, and the anchor is what members sign = decision:
                              nid: 69r2r86e
                              why: >-
                                Extends @0zv3wt9w to the TEL rites, and corrects the premise the design gave for the registry nonce. The design said members must share a nonce so all derive the same registry identifier, replacing vlei-qvi's paste-the-value ritual by carrying the nonce in the proposal. MEASURED 2026-08-18: THAT IS INSUFFICIENT ON THE V2 TEL heti uses. A registry-inception event's SAID covers its timestamp as well as its nonce — the ACDC spec makes the rip field order [v, t, d, u, i, n, dt] with all fields required (spec-body.md:1985) — so two members sharing a nonce and deriving a second apart still derive DIFFERENT registries. vlei-qvi's ritual works because v1 vcp takes a nonce and has no dt at all, so carrying that premise across would have shipped a ceremony that forks on the clock and forks silently, since nothing about the divergence is visible until two members disagree about which registry exists. THE ANSWER IS THE ONE @0zv3wt9w ALREADY GAVE for the KEL: the proposal carries the EVENT, not the configuration, so everything the identifier derives from is pinned by the artifact rather than reconstructed from parameters each member supplies. u and dt are both inside the event. The nonce parameter is kept on create_registry, because unpredictability is a real property a caller deriving a nonce from its own seed wants, but it is documented as buying unpredictability and NOT agreement — the ceremony is the only convergent path. WHAT MEMBERS SIGN IS THE ANCHORING INTERACTION EVENT, NOT THE TEL EVENT, because a v2 TEL event is never signed at all: it is authenticated by an anchor in the issuer's KEL, and the fork's own verifier says so (keri/acdc/registring.py:515). So a TEL rite is the same four steps over an ixn that happens to seal a TEL digest, and completion is a KEL question before it is a TEL question. THE ARTIFACT ORDERS ITS NESTS ANCHOR-FIRST, which is what lets the whole ceremony stay unchanged: because the first nest is a KEL event under the group's own identifier, the reading, folding and envelope code all work without a hook. Folding the anchor folds the whole act, and that is a security property rather than a convenience — the anchor's seal pins the TEL event's digest, so a member returning a matching anchor over a different registry event is impossible by construction. It follows that the seal must be CHECKED: an artifact whose anchor seals a digest other than the event it carries would have members signing an anchor for something they never reviewed, and that is refused by name. Rejected building on keripy's multisigRegistryInceptExn, multisigIssueExn and multisigRevokeExn: all three hardcode the v1 wrapper with no v2 branch, unlike multisigInceptExn, and embed ilks heti never produces. Tradeoff: a TEL ceremony's signed artifact is a KEL event, so a reader looking for where the registry event gets signed will not find it and may conclude something is missing.
                        Review reports drift; join and assemble refuse it = decision:
                          nid: 9m5urzxh
                          why: >-
                            Refines @8se38kck, whose letter says "review and assemble refuse a configuration whose members have moved off what it pinned". Review does not refuse. It REPORTS drift per member as data, and JOIN and ASSEMBLE refuse by name. Recording this because the earlier node names review among the refusers, and a reader who found the code disagreeing with it would be right to distrust one of them. WHAT THE ORIGINAL NODE IS FOR is that drift is caught where it can still be acted on, rather than surfacing later as a signature that verifies against an event nobody can name. Reporting serves that purpose better than raising does. Review is the read model a screen renders — it is heti's answer to the participant and configuration tables kli prints before asking Join [Y|n]? — and a review that raises gives the screen nothing to show at the exact moment a person needs to see WHY the configuration is stale and WHICH member moved. A row that says a member has rotated is actionable; an exception is a dead end that a caller can only translate back into the same sentence with less information. Review also derives no identifier and writes nothing, so refusing there protects nothing: the acts that could derive an identifier off a stale pin are join, which signs, and assemble, which folds signatures into an event, and both refuse. The decision @8se38kck actually made — that a stale configuration is refused by name rather than silently deriving a different identifier — is therefore honoured unchanged; only the enumeration of which verbs carry the refusal moves, and it moves toward the verbs that can do the damage. Rejected leaving review as a refuser to keep the letter of the earlier node, which would have made the read model an exception path and taught every caller to wrap it in a try to find out what a screen needs to display. Rejected also silently narrowing the earlier node's wording without a record, which is the failure @8se38kck's own commit was written to avoid one level up. Tradeoff: two verbs enforce a rule a third only describes, so a caller that reviews and then acts on something other than heti's own join or assemble gets a warning rather than a wall. That is the correct shape for a read model, and it is why join and assemble check for themselves rather than trusting that review was consulted.
                        A threshold's datatype carries its meaning at the library seam = decision:
                          nid: 5r0q6m9l
                          why: >-
                            Decided with Daniel 2026-10-01 (tick 6hpq). isith and nsith on propose_group and propose_rotation take three shapes, and the Python type says which: an int is a COUNT of signatures, which heti hex-encodes for the wire; a str is KERI's own kt wire form, a hex-encoded integer as the spec defines it (kswg-keri-specification spec/spec-body.md:327), passed through as written; a list or tuple is fractional weights. Measured the same day: before this, an int was stringified and then read as hex, so isith=10 meant sixteen and the only way to say ten was 'a' — the caller who used the type that plainly means a count had it silently changed. Rejected renaming the parameter isith_hex: it also takes weights, which are not hex at all, and isith/nsith is the vocabulary keripy and kli use. Rejected refusing multi-digit strings that are not explicitly hex: a str is the wire form by this rule, and refusing legitimate wire-form input would make heti stricter than the spec. The TUI's decimal-in translation (tui/commands.py _threshold) stays, since a person types text. This also makes the two thresholds on one call agree, since toad is already a plain int. A bool is refused as a count, because Python treats True as 1 and nobody means that. Tradeoff: a library caller passing the string '10' meaning ten still gets sixteen; that caller has chosen the wire form, and the docstring says what it means.
                    Screens say multisig, and a person learns the word = decision:
                      nid: 2u7yextt
                      why: >-
                        Daniel ruled 2026-08-17 that heti's screens say MULTISIG, in that word, and that a person is expected to learn it. This deviates from @7eqlgph8, which says a group identifier "appears among my own identifiers, marked jointly controlled", and from the two-register convention's instinct to find a plainer phrase for a term of art. Recorded because code that quietly contradicted a node would leave a reader unable to tell which of the two was current. THE REASON IS A DISTINCTION HETI DOES NOT YET HAVE BUT WILL. Joint issuance is a separate mechanism specified in kswg-dossier-specification (spec/dossier-spec-body.md, section Joint Issuance at :329), and it is close to multisig's opposite in what is shared: multisig is ONE identifier with several controllers, one KEL, one key state, requiring synchronous agreement on sequence numbers, while a joint issuance is SEVERAL identifiers each endorsing from its own KEL, combined by a threshold operator (MxN, RMxN, MxQ, RMxQ) in a dossier's edge graph, whose members "contribute signatures or seals to a dossier at different times and via different channels without immediate impact on a shared KEL" (:339). NOTHING IS JOINTLY CONTROLLED IN A JOINT ISSUANCE, which is exactly what distinguishes it. So a screen calling multisig "jointly controlled" would teach a person the wrong contrast and strand them the moment joint issuance ships, and every plainer synonym reachable for multisig — shared, group controlled, co-held — fails the same way, because each describes the general idea of acting together rather than the specific mechanism of a shared key state. Daniel's further judgment is that joint issuance is likely the better model in the long run, with multisig becoming a specialized mode of it, so user-friendly terminology buys little here and would misdescribe the specialized thing once the general thing exists. Rejected coining a Bakobo-specific word, which would have to be taught anyway and would not appear in any other KERI tool a person meets. Rejected keeping "jointly controlled" until joint issuance actually arrives, since renaming a term people have learned costs more than teaching the right one once. WHAT THIS DOES NOT DISTURB is the two-register rule itself (@2v6pr7st's register note and the facet glossary entry): screens still say identifier, contact and alias, and still never say facet or AID. "multisig" is domain vocabulary a person acquires, not an implementation word leaking upward — the test is whether the word names something the person is deciding about, and a person joining a multisig is deciding precisely about its multisig-ness. Tradeoff: the first screen a person meets carries a term they may not know, and the screens must therefore carry their own explanation — how many other people will be able to act as the identifier, and how many of them must sign — rather than resting on the word to convey it.
                    A group appears among my contacts; what is mine is the identifier I take part with = decision:
                      nid: 6z382ntl
                      why: >-
                        Refines @7eqlgph8, decided with Daniel 2026-10-05 (ticks 6sad, Q-NK0Q). @7eqlgph8 said a jointly controlled identifier is 'one of MY identifiers that I happen to share' and listed it among my own. The two models diverge mainly in WHERE the group appears, and the answer is among contacts. What appears among my identifiers is the identifier I take part with — my member AID, a facet of mine before, during and after any membership — and never the group itself. The group is an identifier with a meaning of its own, independent of any one party's membership: it is tracked and refreshed as a contact before I join, while I am a member, and after I leave. Membership is a relation between my member identifier and the group's, over a span of the group's key history, so it is current or historical; it is true that I WAS a member of a group after I have stopped being one, and nothing about that fact needs destroying or demoting. Authority to act for the group — propose, join, assemble — derives from current membership at the group's current key state, never from where the group is listed. Measured 2026-10-01 (6sad probe): under the old listing, a member removed by the others kept the group among its own identifiers at stale key state, with no verb able to move it forward, because assemble refused a non-member, a group facet had no refresh, and resolving the group's OOBI was refused as already mine. Under this model removal is just a refresh of the contact closing the membership span. Unchanged from @7eqlgph8: the ceremony is symmetric, and keripy still keeps the group hab in each member's own store; that is where the bytes live, not what the party is shown as owning. Rejected keeping the group among my identifiers and adding a 'no longer a member' state: it makes ownership depend on a roster other people control. Rejected demoting the group to a contact on removal: it is an irreversible keystore transition keripy has no path for, and it erases the history. Tradeoff: GroupFacet, which subclasses OwnFacet today, is remodelled, and a published type changes shape.
                      children:
                        A member acts for a group through a Membership, and the group itself is a contact facet = decision:
                          nid: 7z63w6ld
                          why: >-
                            Decided 2026-10-05 implementing @6z382ntl, with Daniel's ruling that GroupFacet is replaced outright because heti has no production user and change will never be cheaper. In KERI a group event is the group's act, made of members' contributions: each member signs at its own index under its own key, and the event is valid when those signatures satisfy the group's thresholds (kswg-keri-specification spec/spec-body.md:10, §Fractionally weighted threshold). So the library needs a name for the PAIR that contributes — this member, for that group — and that is a Membership. GroupFacet becomes the group's facet as any party sees it: alias, OOBIs, key state, KEL, roster, refresh, and the read-only record of what the group registered and issued that this lockbox holds; it is listed among contacts and has no mutators, by type. Every verb that contributes to a group act moves to Membership — proposing a rotation, a registry, an issuance, a revocation or a grant, signing a payload — and joining and assembling resolve the acting member the same way. Authority is two spans, not one bit, because a rotation establishes signing control and rotation control separately (spec-body.md §General Pre-rotation, §Custodial Rotation): a member can contribute to a signing act only while the group's current key list holds its key, and to a rotation only while the prior-next digest list commits to its next key. Both spans are computed from the group's KEL against the member's own key history, never stored, so a refresh that brings in a removing rotation closes them with nothing to update; a Membership whose spans have both closed is history, and every contributing verb refuses by name. Rejected keeping the verbs on GroupFacet with the acting member resolved from keripy's cached member hab: that is the mechanism that let a removed member's lockbox keep passing the is-mine check (a lockbox holding a group hab is not a current member), and it hides which of a lockbox's members is acting. Rejected a contact subtype distinct from GroupFacet: the name already says what it is, and renaming every call site buys nothing. Tradeoff: every group verb's call site changes, and the TUI's 'use <group>' now resolves which of my identifiers contributes, refusing by name when more than one could.
                          children:
                            heti replaces keripy's locallyContributedIndices at import, until the pin can move = decision:
                              nid: 7e4n6uzq
                              why: >-
                                Decided with Daniel 2026-10-06 (tick 6ftf, Q-JRZB). keripy's Kever.locallyContributedIndices, which valSigsWigsDel uses to drop a remotely supplied signature claiming to be a LOCAL member's, takes the index of the local member's CURRENT key in the event's signing list and raises ValueError when it is absent. A member the others removed is exactly that case, so its lockbox could never take in its own removal and kept presenting authority it had lost (tick 6sad). The same code is on WebOfTrust/keripy main (b3ea9cdd6). heti's keripy pin is frozen until the 17 Nov 2026 SEDI demo, so a fork fix cannot reach heti before then; Daniel chose fixing it now over deferring removal-by-others. The replacement returns the index of EVERY key in the list that the local member has ever had, read off the member's own establishment events. It is never looser than keripy's: it drops every signature keripy's would, plus those keyed by an older key of a member that has rotated its own AID since the group's event, which keripy's misses; and where keripy crashed it filters correctly. Applied once, when heti's produce half is imported, and only to that one method. A guard test fails the moment keripy's own method stops raising on a removed member, so the replacement is removed rather than outliving its reason, the pattern tests/produce/test_ipex.py uses for the IPEX artifact tail. The same fix goes on a bakobo/keripy branch, and an upstream issue is drafted for Daniel. Rejected absorbing the group's rotation as a stranger's KEL (out of db.prefixes and db.groups for the refresh): it disables the local-member filter outright. Rejected deferring until the pin moves: it leaves 6sad half-fixed for six weeks. Tradeoff: replacing a dependency's method reaches every keripy user in the process that imports heti; today that is heti's own callers, and imbu, which pins an older heti commit, only when it re-pins.
                A home is held by one process at a time, and the kernel is what releases it = decision:
                  nid: 43f5l56f
                  why: >-
                    A home is held by ONE PROCESS at a time, refused with a typed error, and the kernel is what gives the hold back. Raised by imbu's control-plane design (2026-08-27/28): imbu's service holds a home open for the service's lifetime, because a service answering while the principal sleeps cannot unlock per request. Sequential handback is fine and nothing about a lockbox is owned across a process lifetime; CONCURRENT ownership is what this refuses. Until now "stop the service before you run the TUI" was a CONVENTION, and @3qsuwul8's own argument condemns it: a boundary that cannot be enforced is theatre, and this one can be. It belongs here rather than in imbu because heti owns lockbox lifetime and imbu can enforce nothing against heti's own TUI.

                    THE HAZARD IS NOT WHAT IT LOOKED LIKE, and the correction is the reason to read this node. The obvious claim -- two processes on one LMDB environment corrupt it -- is REFUTED by LMDB's own documentation, read 2026-08-28 rather than assumed. LMDB supports concurrent multi-process read/write as a first-class feature: "Writes are fully serialized; only one write transaction may be active at a time", enforced by a robust pthread mutex living in the shared lock file, and copy-on-write "provides resistance to corruption and eliminates the need of any special recovery procedures after a system crash" (lmdb.h, mdb.master). Single-writer is LMDB's obligation, not the caller's, except under MDB_NOLOCK. The one corruption caveat LMDB does state is about a SINGLE PROCESS opening a database twice -- "Do not have open an LMDB database twice in the same process at the same time. Not even from a plain open() call - close()ing it breaks fcntl() advisory locking" -- which is the case @3qsuwul8's in-process claim registry already guarded, and which this node now knows is documented rather than merely suspected.

                    WHAT THE SECOND PROCESS CAN ACTUALLY DO, and it reaches the same unrecoverable end by a different road. A home is THREE LMDB environments, keri/ks, keri/db and keri/acdc/reg. LMDB's atomicity is PER ENVIRONMENT and it says nothing about two, so two processes can leave the keystore disagreeing with the event database while every file stays individually intact and nothing raises. That is precisely @6gd83l6k's measured shape -- the keystore holding no key for the key history's current key, a party that signs perfectly and can never rotate again -- and @6gd83l6k's serialization cannot reach it, because per-AID locks are threading objects and do not span processes. So the refusal claims cross-store inconsistency and lost rotation authority, and does NOT claim file corruption, because the documentation refutes that.

                    FLOCK, NOT A LOCKFILE WHOSE EXISTENCE MEANS LOCKED. A service killed with SIGKILL must not leave a home nobody can open, and a staleness-and-recovery policy for a lock file is a second thing to get wrong. Measured 2026-08-28 on this platform: a holder killed with SIGKILL leaves the lock free for the next opener, with nothing to clean up.

                    FLOCK, NOT FCNTL RECORD LOCKS, for two measured reasons. Two file descriptors in ONE process conflict under flock and do NOT conflict under lockf, so flock refuses the same-process case as well as the cross-process one and no second mechanism is needed to cover it. And LMDB itself uses fcntl byte-range locks internally, one byte at an offset equal to the pid, for reader liveness -- a different primitive, so heti's hold cannot collide with keripy's.

                    THE IN-PROCESS REGISTRY STAYS, AND IS CHECKED FIRST, even though flock alone would refuse both cases. The remedies are opposites: a second handle in one process is answered by sharing the first, and another program is answered by stopping it. Collapsing them would lose the distinction the busy/open split already argues for. So @3qsuwul8's registry keeps its meaning and a third leaf is minted beside it for the cross-process case.

                    THE REFUSAL NAMES WHO HAS IT. The holder writes its pid and program name into a file at the top of the home on acquiring, and a refused opener reads it. Best-effort by construction and said so: the holder can die between the failed lock and the read, so an unreadable, empty or garbage file degrades to naming the path alone rather than failing. The file is called `holder` rather than `lock` deliberately -- naming it for the mechanism would invite exactly the misreading this node refuses, that a file's existence is what locks a home.

                    TRADEOFFS, both real. heti becomes POSIX-only, which is recorded as an OPEN TENSION rather than settled here, because it deserves the discomfort. And one more file sits at the top of the home and travels into every archive, alongside the configuration copy already there -- inert on arrival, since a hold is a fact about a running machine and never about a file's contents.
                Committed next keys are sealed under a recovery code the lockbox never holds = decision:
                  nid: 7eg285mu
                  why: >-
                    Tick 34is, from keri-review-panel finding SKP-F6. Pre-rotation protects a controller only if the key committed to sign the next establishment event is somewhere a thief of the current key did not reach. MEASURED 2026-10-12 (tests/produce/test_split_next_keys.py): a lockbox holds both, twice over. keripy stores the committed next private key beside the current one, AND its default salty algorithm keeps one salt per identifier from which every key it will ever have is derived, so deleting every stored key still leaves the next key one derivation away. A backup is the whole home (@0sp4ygs0), so the archive carries the same. Anyone holding the lockbox or its archive plus the passcode can out-rotate the controller, which is the loss KERI calls unrecoverable. DECISION, Daniel 2026-10-12 choosing between two shapes: a committed next key is kept in the lockbox only SEALED, under a key derived from a RECOVERY CODE that heti generates once at create, shows once, and never writes anywhere. The person keeps the code apart from the lockbox, on paper by default. Identifiers use keripy's randy algorithm, so no salt in the lockbox can derive a future key. The code is 160 random bits as 32 Crockford base32 characters. heti accepts only that format, so nobody can shorten it to a memorable phrase, and the TUI never lets a person choose one; a library caller who builds a code by hand instead of calling new_recovery_code can still pick a weak one, which no format check can detect, and is the caller's to answer for as with any key. heti stores only a check value, so a mistyped code is refused before it seals anything. Against a quantum adversary a 160-bit code costs about 2^80 by Grover search, above the 2^64 of AES-128 that NIST accepts as its lowest post-quantum category. Mint, rotate and abandon need the code, because each creates or consumes a next key; signing, issuing and every other act need only the passcode. The lockbox may hold the code in memory for the lifetime of one open, never on disk. WRITES NEVER TOUCH THE PASSCODE, MEASURED 2026-10-12: sealing a next key after keripy wrote it was not enough, because keripy writes every new private key under the passcode's encrypter and LMDB never zeroes a freed page, so the deleted copy stayed in data.mdb, carvable by anyone with the files and the passcode and copied verbatim into a backup. So for the span of a mint, rotate or abandon the keystore's encrypter is swapped, per thread, for one derived from the code; the current keys are rewritten under the passcode afterwards and the next keys sealed. A crash inside that span leaves keys under the code's key, never the passcode's, and the next act that holds the code repairs them. WHAT THIS GIVES: the lockbox and its archive cannot produce a committed next key without the code, and the code produces nothing without them. The code never changes, so recovery is one evolving backup plus one static sheet of paper. REJECTED A SEPARATE NEXT-KEY STORE outside the home under its own secret (the first draft of this node): a store holding only next keys changes at every mint and rotation, so its backup goes stale each time and a person must re-back-up two evolving things; it buys a something-held factor where this buys something-known, which Daniel judged not worth the staleness. REJECTED SEALING TO AN X25519 PUBLIC KEY, which would let mint run without the code: a quantum adversary who copies a lockbox today opens the next keys later, contradicting the claim that KERI commits to next keys in a form quantum computers cannot usefully attack (why-acdc paper section 6.6). Symmetric sealing at 256-bit keys keeps that claim; an ML-KEM seal would give both properties and is deferred for want of a dependency heti can vouch for. REJECTED two artifacts cut from one unsplit store at backup time: the live lockbox would still hold both keys and the salt. REJECTED stripping stored next keys while keeping salty derivation, which the measurement shows changes nothing. TRADEOFFS ACCEPTED. Losing the code loses the ability to rotate or abandon, permanently, while the lockbox keeps signing. Unattended rotation is impossible by design. A backup taken before a rotation no longer signs after it, because the key that became current was sealed and the old archive never held it in the clear; recovering from such an archive means rotating again with the code and the key history fetched from witnesses, which heti does not build here. A memory-scraping attacker on a machine where the code is held for an open gets both; that is the price of not retyping 32 characters at every mint, and the TUI holds it only for a sitting. MIGRATION: a lockbox made before this has no code; it is given one by an explicit act, and each salty identifier in it is moved by its next rotation, which commits to a fresh randy next key under the seal. Until then the identifier reports itself not split. Group identifiers need nothing new: a group commits to its members' own next keys, which each member's own rotation already seals and unseals. Approved by Daniel Hardman 2026-10-12 (Q-VKQF); hand-edited after minting because i is add-only.
                ? Every persistent store heti opens is mapped large enough for a Utah issuer, and a store's own failure arrives as a heti code = decision
                : nid: 023sxlw5
                  why: >-
                    MEASURED 2026-11-03 by keri-bench bench-stock (imbu eda942c6, heti 70c7d8e): a single issuer held 1.5-1.7 credentials a second until its registry store, keri/acdc/reg/lockbox/data.mdb, reached 104,853,504 bytes at 24,681 credentials, which is keripy's LMDBer.MapSize of 100 MiB. Every later issuance failed with lmdb.MapFullError, 14,549 times, and imbu could only call it e.self.unknown.code.f because nothing below it named the condition. The event store beside it was at 78 MB, so it was a few thousand credentials behind. That is about 4.2 KB of registry and 3.2 KB of events per credential, and nothing heti does makes either smaller. SO HETI SETS THE MAP ITSELF, for the Baser, Keeper and RegBaser of a lockbox and for the Baser, Keeper and Reger of the KERI 1.x holder: 16 GiB each by default, which is a million credentials at the measured rate with almost four times headroom, and HETI_LMDB_MAP_SIZE in bytes overrides it for the whole process. On Linux and macOS an LMDB map is reserved address space, not disk; the file grows only as pages are written, so an idle home costs nothing for the larger number. Windows preallocates the file to the map size, which is the one platform where the default is a cost, and the reason it is overridable rather than larger. Rejected raising keripy's class attribute for the process: heti is a library, and a process that also runs witnesses or other keripy stores would have their maps changed by importing heti. The size is set on keripy's class only for the duration of an open, under the lock heti already holds there for the same kind of redirect (@4ee64h25), and then on the open environment itself, so keripy's own KERI_BASER_MAP_SIZE cannot shrink heti's choice. A HOME THAT ALREADY HIT THE CAP RECOVERS BY RESTARTING. LMDB takes the larger of the requested size and the one recorded in the file, so reopening a full store at the new size gives it room before anything is written, which is why the size is applied before keripy opens the store rather than after. The per-verification scratch store is mapped the same way, a correction from the land's hostile pass: it holds one replay and is removed when it ends, but that replay is an issuer's whole KEL, and the bench's event store was at 78 MB by 24,681 credentials, so keripy's default would fail a verifier soon after it failed the issuer. Temporary stores keripy opens for its own one-off checks keep its default. An LMDB failure while a store is still opening, before any environment is held, is renamed by the same code, as is one outside any transaction, such as a named sub-db that cannot be opened. A STORE'S FAILURE BECOMES A CODE. keripy translates MapFullError to its own DatabaseError on some write paths and not others, and a raw lmdb error escapes the rest, so heti wraps each persistent store's environment and translates every lmdb error leaving a transaction: a full map is e.self.resource.store.full.f and anything else LMDB raises is e.self.unknown.store.f. Both are permanent, because retrying the same write against the same map fails the same way; the remedy is an operator's, which is why the code says self.resource and its hint names the variable and the restart. THAT IS NOT ENOUGH ON ITS OWN, found by the first end-to-end test: keripy catches Exception around its own steps in 78 places and re-raises something else, so a mint into a full store left Hab.make as a ConfigurationError naming heti's code inside its message, and an anchor would leave Hab.interact as a ValidationError. So every public callable on the produce surface and the KERI 1.x holder is wrapped once, mechanically, when the package is imported: a failure whose chain of causes holds a store error is re-raised as that store error, with what wrapped it kept as its cause. The store error wins even over a heti code, because nothing else can succeed until an operator acts, and that is the precedence rule the error standard gives. Rejected writing that catch at each call site that reaches keripy: a hundred verbs do, and enumerating them by hand is how one gets missed, where a wrapper over the published classes cannot miss a verb added later. Rejected translating keripy's DatabaseError as well: keripy raises it for its own semantic refusals, which are keripy's to name. Tradeoff: an error raised as a BakoboError inside keripy is no longer a KeriError, so a keripy loop that catches KeriError and carries on now stops instead. For a full store that is the right outcome, since every later write fails the same way, and silence there is what let 14,549 failures read as one unregistered code.
                  children:

                    The witnesses heti stands up are mapped like every other store heti opens = decision:
                      nid: 990l7xgs
                      why: >-
                        MEASURED 2026-11-05 by keri-bench bench-stock at 40,000 credentials (imbu e912ec4b, heti fc25249): two of the bench's three witnesses, built on heti.demo.witnesses, raised lmdb.MapFullError in processEscrowUnverWitness at 06:07-06:08 with their Basers at 104,853,504 bytes, keripy's 100 MiB, and with two of three unable to write, issuance stalled at toad 2. A witness stores every event of every controller it witnesses, about 2.6 KB per issuer event, so a Utah issuer fills it at roughly the same count that filled the issuer's own registry store. The parent decision sized only the stores of a lockbox and of the KERI 1.x holder and rejected changing keripy's class attributes for the process, because heti is a library and a process may run keripy stores heti does not own. The demo's witnesses are not such stores: heti builds them, names their homes and closes them, so they are heti's to size. SO Witnesses opens each witness's Baser, Keeper and Mailboxer under the same opening and held steps as a lockbox, at the same HETI_LMDB_MAP_SIZE-overridable 16 GiB, and sizes the Reger that keripy's setupWitness builds inside itself by opening it under the same step. The stores are opened through one function, open_witness_stores, rather than inline in start, because keri-bench's restartable witnesses copy start's loop to change the port and the home; a copy of an inline open would keep keripy's size, which is how the bench's witnesses filled while heti's own were never measured. Rejected setting keripy's KERI_BASER_MAP_SIZE in the demo process: it reaches only the Baser, not the Keeper or Mailboxer, and it would change the size of any other Baser the process opens. Temporary witnesses are mapped the same way although they are cleared at stop, since a demo or a bench can run long enough to fill one. bakobo/witness's production witness opens its stores itself and is sized there, under its own intent.
                A lockbox's passcode is generated by heti, never chosen by a person = decision:
                  nid: 58jdqk6c
                  why: >-
                    A passcode is called a passcode rather than a password or passphrase because it is arbitrary, generated for robustness, and does not accommodate weak human input (Daniel, 2026-11-30; glossary 'passcode'). heti had accepted any string of 21 or more characters a caller chose, and keripy derives the keystore's encryption key from only the first 21, read as base64 (keri/app/habbing.py:265, bran[:21]): a long phrase was cut short without a word, and a space failed deep inside keripy (the 2026-10-09 newcomer trial). SO heti GENERATES EVERY PASSCODE, IN KERIPY'S OWN FORMAT. produce.new_passcode() makes 21 characters drawn at random from ASCII letters and the digits 1 to 9, about 124 bits, exactly as kli passcode generate does (keri/cli/commands/passcode/generate.py). Lockbox.create, open and back_up refuse a passcode that is not exactly 21 base64url characters with e.input.format.passcode.f, and an archive secret is held to the same format with e.input.format.secret.f. Exactly 21, not at least 21, because keripy reads only 21 and a longer string would promise strength it does not have. heti hands the passcode to keripy unchanged, so there is no derivation of its own to get wrong. The format is no secret, so naming a malformed passcode tells a guesser nothing a wrong one would not. What heti cannot check is randomness: a person can still type 21 characters of their own, and new_passcode is what makes the right thing the easy thing. The TUI generates the passcode at create and shows it once, as it shows the recovery code. REJECTED the recovery code's Crockford format (@7eg285mu), tried first on 2026-11-30: it forgives transcription from paper, which a recovery code needs and a passcode kept in a password manager does not, and it needed a derivation step to reach keripy, whose first cut silently discarded 34 of its 160 bits. Daniel asked why the passcode was not simply in the format keripy already requires, and there was no good answer. REJECTED stretching a chosen passphrase through Argon2id with a per-lockbox salt (#39's @47u6w0xp, approved 2026-10-09 and never merged): it strengthens the weak input the word passcode exists to exclude, and it needed a salt file, an archive format version and five fixes from codex's review. REJECTED keeping the 21-character floor on chosen strings, which measured length rather than randomness. Supersedes the floor in @60sgyvuq. Tradeoffs: a person cannot remember a passcode and keeps it in a password manager, and an application keeps it in its own secret store; any lockbox whose passcode is not in the format stops opening, accepted because none holds identifiers that matter (Daniel, Q-DRTX, 2026-11-30). The KERI 1.x holder in heti.anchored.interop.keri1 is unchanged, because it opens stores other tools made under their own passcodes. Approved by Daniel Hardman 2026-11-30 (Q-YS3C, then the format question that followed).
            Witnesses are stated per AID, and witnessing completes at toad = decision:
              nid: 0wrjurj0
              why: >
                Two halves of one question — what heti asks of a caller about witnesses, and when it
                says the witnessing is done.
                HETI HAS NO DEFAULT WITNESS POSTURE. The caller states the witness set and the
                threshold per AID, and heti does not choose. Incepting without witnesses is supported
                and is NOT a good normal posture in any deployment, so a library default is precisely
                how the weak posture would get adopted silently — the same reasoning that makes
                `recency` a required keyword with no default on the volatile tier (@j5r4mt): a
                security-relevant knob that degrades quietly has to be a decision the caller makes on
                the record. Applications may and should default; heti is not the layer that knows a
                deployment's witnesses. Rejected an empty default, which reads as neutral and is not:
                it ships the weak posture to everyone who does not think about it. Consequence for the
                first consumer: imbu's planned init incepts transferable with no witnesses and toad 0,
                which is the shape this argues against, and that node is owed a correction on imbu's
                side rather than a workaround on heti's.
                WITNESSING COMPLETES AT TOAD, and this is a keripy API not to adopt rather than a
                hazard to design around — the earlier reading, that receipting "blocks indefinitely",
                was wrong about what blocks. Measured 2026-08-12: keripy accepts its own inception with
                witnesses designated and zero receipts collected, accepted true and wigs empty, so
                INCEPTED and WITNESSED are genuinely separate states. Nothing stalls in the protocol:
                once toad is satisfied the event HAS occurred, the controller is accountable for it,
                and every external party sees a valid event, while the controller legitimately goes on
                pursuing the remaining witnesses forever through escrow. What never arrives is keripy's
                notification — WitnessReceiptor pushes its completion cue only after every witness has
                receipted (agenting.py receiptDo), with no threshold and no timeout. So heti reads toad
                satisfaction off the receipt count and returns there, and the pursuit of stragglers
                continues behind it. Rejected waiting on keripy's cue, which would make one unreachable
                witness look like a failed inception when the inception succeeded; rejected folding
                receipting into incept and rotate, which would inherit that wait and hide the
                distinction the protocol draws.
                OWED, NOT SETTLED HERE: how heti submits events to witnesses and collects receipts.
                @pskhoz found an unauthenticated HTTP read endpoint that let the consume half fetch
                without a keystore or the hio bridge, and the produce direction has no such luck —
                submission goes through keripy's Doer-based messengers, so this is where @y3f6nk's
                bridge finally has something behind it. That belongs to the witnessing slice's own
                design.
                Tradeoff: every caller states a witness set, including the ones who would rather not
                think about it, and heti's ergonomics are worse than a library that quietly picks
                something. That is the intended direction of the trade.
              children:

                The hio bridge is one Doist pumped from a coroutine, bounded by an injected clock = decision:
                  nid: 8hxytgpm
                  why: >
                    Pays the debt @y3f6nk booked and @0wrjurj0 pointed at. Witnessing is the bridge's
                    first caller and, until now, its only justification, so the shape was chosen
                    against a measurement rather than in the abstract.
                    THE SHAPE. heti holds one hio Doist per lockbox, enters it lazily on the first
                    operation that needs the network, and drives it from an async coroutine that
                    calls doist.recur() and then awaits asyncio.sleep(tock). Every wait is a
                    predicate over heti's own database — has the receipt count reached toad — never a
                    keripy cue, and every loop is bounded by a deadline read from an injected clock,
                    so a timeout is reachable in a test without a real wait and without patching
                    datetime. Nothing about hio crosses the public boundary: the Doist, the Doers and
                    the clients are private attributes, which is the property @y3f6nk's structural
                    test already checks.
                    MEASURED 2026-08-12 rather than assumed, on the loopback harness: two witnesses,
                    inception receipted 2 of 2 through this loop, and the longest single recur() was
                    10ms. That is the number that decides the design, because the objection to
                    pumping a synchronous scheduler from an event loop is that it blocks the loop.
                    10ms at a 31ms tock is a scheduler that is idle most of the time, and it is
                    bounded by hio's own contract that a Doer yields rather than blocks.
                    REJECTED RUNNING THE DOIST IN A THREAD, which is the obvious alternative and buys
                    a loop that never stalls, at the price of every keripy structure the Doers touch
                    becoming shared mutable state across a thread boundary — the LMDB environment,
                    the Kevery, the manager's key state. @6gd83l6k measured what concurrent access to
                    exactly those structures costs, and the answer was a destroyed identity. Putting
                    the scheduler on the calling thread means the per-AID lock the mutators already
                    take is the whole story; a thread would need a second, different discipline for
                    the same data.
                    Rejected asyncio.to_thread around a blocking receipt call for the same reason,
                    and rejected hio's own Boss/Crew multiprocessing as a great deal of machinery for
                    a loop that is idle 70% of the time.
                    Tradeoff: a caller who blocks its event loop elsewhere slows heti's receipting,
                    because heti's progress is paced by how often its coroutine is scheduled. That is
                    visible as a longer wait, never as a wrong answer, and the deadline still fires.

                A witnessed verb returns at toad, and stragglers are pursued over one long-lived lane per witness = decision:
                  nid: 887nwptd
                  why: >-
                    Makes @0wrjurj0's 'completes at toad' true under a slow witness and pays tick 5h3j. Decided with Daniel Hardman 2026-10-15 in the concurrency-design interview (keri-adoption design/concurrency-design/interview.md; measurements in probe/RESULTS.md beside it). MEASURED: three witnesses, toad 2, the third answering after 5 s: anchor returned after 5.19 s holding 2 receipts (tick 2ia4). heti detects toad, then _propagate queues a request per witness and waits for every client's queue to drain, and hio sends a client's next request only after its previous response, so propagation to the slow witness waits behind its unanswered /receipts call. Row W1 passed anyway because its witness is unreachable rather than slow. Also MEASURED: every witnessed event enlisted three new HTTP-client Doers that were never removed, and CPU per anchor grew from 30 ms to 230 ms over 400 events (tick 5h3j). THE SHAPE: one long-lived connection per witness per lockbox, shared by every AID, replacing a client per event. The verb returns the moment toad is met. Late receipts are absorbed and propagation delivered on that lane in the background until each witness holds the full tally, which is not optional: keripy will not serve the OOBI of an event a witness does not consider fully witnessed. A lagging witness's backlog is capped at the latest state rather than a replay of every intermediate message. Lanes wake on socket readiness and sit at zero CPU with nothing in flight (@5y3q6g25), so an idle home stays idle. Witness-side repair, where a witness fetches missing receipts from its co-witnesses, is bakobo/witness tick 4qot and complements this rather than replacing it, since only the controller sees every receipt. REJECTED keeping the per-event client and only skipping the second wait: it fixes 2ia4 and leaves the leak, and late receipts would still never be read. Tradeoff: a lockbox now owns background work that outlives the call that caused it, so close must stop it promptly and a reopen must resume outstanding propagation.

                  children:
                    A lane is an asyncio task over httpx that sleeps until there is work, and receipting leaves hio's scheduler = decision:
                      nid: 2895dm2h
                      why: >-
                        How @887nwptd is built, chosen by the heti-parallel worker on 2026-10-16 and open to Daniel Hardman's review at the land gate. It supersedes @8hxytgpm for receipting, which was the hio bridge's only caller. THE SHAPE: one task per witness per lockbox, holding an httpx client and a set of AIDs it owes a delivery; it awaits an asyncio.Event when that set is empty, so it costs nothing while idle and wakes on socket readiness while busy, which a Doist pumped every 31 ms tock cannot do (@5y3q6g25). A caller waits on a per-AID event that a lane sets when it parses a receipt, so N waiters cost N wakeups per receipt and no scheduler turns at all (tick 5h3j's second half). Each lane owes per AID only the latest state: the witness's own receipt for the latest event, the full tally of everyone else's receipts for it, and, when the witness is behind, the events it is missing, found by walking back to the last event it receipted. A witness down for many events therefore gets one catch-up, never a replay of every message it missed (row W14). WHY NOT KEEP HIO WITH ONE CLIENT PER WITNESS: it fixes the leak, but the scheduler still has to be pumped on a tock while anything is in flight, a waiter still costs turns, and a straggler's background work would need a pump that outlives the call, which is a second polling loop. httpx is already heti's HTTP client on the consume side and for OOBIs, with the same bounded-read discipline (@43yrwwmz). keripy's address policy (checkUrl) still runs on every witness URL before a lane connects to it. OWED WORK SURVIVES A CLOSE: an AID is recorded in a small store in the lockbox's own database when an event is handed to the lanes and removed when every lane has delivered, so a reopen resumes exactly what was left. LOOPS: a lane lives on the event loop that started it, and a call from a different loop restarts the lanes there, carrying their owed work, once nothing of that loop's is in flight: no witnessed call under way, no lane owed or delivering, no anchor queue busy. That covers each operation under its own asyncio.run, and those run in a thread beside a loop that is merely alive, as heti's demo does. While the other loop is using them, as when two threads each drive a witnessed AID of one lockbox at once, the call is refused with e.state.conflict.lockbox.loop.r before anything is written (mint, anchor and every turn hold the lanes from before they write, claimed and counted in one step under the lanes' guard, so two loops cannot both find them free), because moving the lanes would strand the first loop's waiters and a second queue would let a successor reach the KEL before its predecessor reached toad. Unwitnessed AIDs are unaffected and stay free to run from several threads (@69ln7vtw). heti's TUI runs each command under its own asyncio.run, which cancels whatever is still running when the command ends, so the TUI waits a bounded few seconds after each command for every lane to finish or start backing off; whatever is left resumes on the next command that receipts. Tradeoff: the receipt and propagation formats are rebuilt from keripy's streamCESRRequests rather than called, because that helper is written against hio's client.

                    heti answers keripy's fetchWitnessState from key state when it can, until the pin can move = decision:
                      nid: 3hdhgz66
                      why: >-
                        Found by row P2 on 2026-10-16 by the heti-parallel worker, and made without Daniel Hardman because the worker runs unattended; it is the second runtime replacement of a keripy method after @7e4n6uzq, so it is flagged for his review at the land gate and is cheap to revert. MEASURED: with the per-event client leak fixed (@2895dm2h), CPU per witnessed anchor still grew about sevenfold over 400 events, and the profile put 18.9 s of 29.7 s in keripy's Kevery.fetchWitnessState, called from processReceipt for every receipt parsed, heti's and the witnesses' alike. It walks the KEL backwards from the receipted event to the last establishment event, so on an AID that anchors with interaction events every receipt costs a scan of its whole history since its last rotation: at 400 events that was 21 ms a receipt, and a long-lived issuer AID would grow without bound, which is exactly the KERI-006 issuer's shape. THE REPLACEMENT answers from the kever when the event asked about is at or after the kever's last establishment event, since the witness state of every such event is the kever's current witness list, which is what keripy stored for that establishment event; anything earlier goes to keripy's own method unchanged. Same answer, O(1) instead of O(events since the last rotation), and an equivalence test pins it across rotations that change the witness set. The fix belongs in keripy; it goes on a bakobo/keripy branch, and an upstream issue is drafted for Daniel in keri-adoption plan/drafts. Rejected keeping the cost and loosening P2: the test exists to catch per-event growth, and this is per-event growth. Rejected rotating periodically to bound the walk: it changes keys to work around a scan. Tradeoff as for @7e4n6uzq: the replacement reaches every keripy user in a process that imports heti's produce half.

                    ? At toad means toad witnesses each hold toad receipts, so the identifier a verb returns is one its witnesses will serve = decision
                    : nid: 2ulflkg3
                      why: >-
                        Found on 2026-10-16 by the heti-parallel worker when nine TUI rows failed under the lanes, and made without Daniel Hardman because the worker runs unattended, so it is flagged for his review at the land gate. MEASURED: tests/tui/test_network_commands.py mints a facet with two witnesses at toad 2 and resolves its OOBI from the first witness at once; with propagation moved wholly into the background the witness held only its own receipt, keripy's OOBI endpoint answered 404, and resolve failed as e.env.oobi.timeout.r. A caller who mints and hands over an OOBI straight away, which is imbu's shape, would see the same. THE REFINEMENT of @887nwptd: a witnessed verb returns once toad receipts are held AND toad of the witnesses that receipted have been told the others' receipts, so each of them holds toad and will serve the AID. Those are the witnesses that just answered, so this is one more round trip to responsive witnesses and nothing from a slow one, and row W11 still holds. Receipts already in hand still return without any round trip (row W9): the propagation they owe is the lanes' background work. Rejected leaving the window and fixing the tests to wait: it moves a race into every consumer. Rejected waiting for every designated witness to hold the full tally: that is the slowest-witness wait @887nwptd removed. Tradeoff: a witness that receipts and then refuses the tally holds the verb to its deadline, after which the count still meets toad and the verb succeeds.

                    heti indexes the seals of each KEL it searches, so finding an anchoring event does not rescan the KEL = decision:
                      nid: 2efs0w8j
                      children:
                        ? Vetting a registry event finds its anchor through the same seal index, by digest, so judging a head does not rescan the issuer's KEL = decision
                        : nid: 8rsvyujq
                          why: >-
                            Measured 2026-11-03 for witness-kel-growth-2 (plan imbu-donation), offline from the stopped keri-bench fill's own stores on heti 1e6839bc (the Registrar's sqlite and a copy of the Observer's KEL database, no network): the Observer's vet of one head cost 2 ms when its anchor sat at sn 1 to 6, 327 ms at sn 2,234, 798 ms at 6,841 and 1,919 ms at 13,774, and a head anchored past the Observer's last gather cost 1.24 s at about 15,000 events. The cause is the fork's regeventing._scanKel, which vetAnchor calls whenever no source hint is given, and the Observer gives none: it reads and parses every last event of the issuer's KEL forward from sn 0 until one carries the TEL event's SAID among its seal digests, once for each event of the chain, and on a miss does the same over every other KEL the database holds to tell a misanchor from a missing anchor. So a head costs about 0.1 ms times its anchor's sequence number, a 900 s delta batch of about 1,400 heads costs minutes once the KEL passes about 1,000 events against BATCH_JUDGE_TIMEOUT's 120 s, which is where the run's queued batches overran and resubscribed, and a full batch of N heads costs about 0.1 ms times N squared over 2, about 4.5 hours at 18,000 registries, so a recovery never finishes. @2efs0w8j fixed the same shape in keripy's fetchLastSealingEventByEventSeal and left this search alone because it matches by digest rather than by event seal. DECISION: like @2efs0w8j, a runtime replacement of regeventing._scanKel, keripy's own kept for an equivalence test, answered through @2efs0w8j's SealIndex keyed by seal digest instead of by event seal: per database and prefix, each digest regeventing.sealDigests reads from an event's seals maps to the sequence numbers whose last event carries it, extended over what was written since the last lookup and rebuilt when the KEL changed beneath it, exactly as @2efs0w8j's index is. It answers as the walk does: the lowest sequence number up to the prefix's current sn whose last event, read and checked again, carries the digest, as (sn, SAID), or None; no witnessing condition, since _scanKel has none. A digest that is not a string, or a SAID asked for that is not one, goes to the walk, and so does a prefix that is not UTF-8. The index is the walk's answer computed once, so every couple vetAnchor returns, and every refusal its seal rules make (MissingAnchorError, MisanchorError, RootSealError), is unchanged; only how long finding one takes changes, and one read failure the walk would have met below an anchor is not met, as the tradeoff says. Rejected supplying a source hint from the Observer (the chain's anchoring couple), which vetAnchor checks before scanning: the Registrar's chains carry no couple, and a hint that does not pan out falls back to the same walk, so a miss, the expensive case, is unhelped. Rejected changing vetAnchor in the bakobo/keripy fork: regeventing is fork-only ACDC v2 code heti already patches at import, and the fork is being retired from the donation path. ALONG WITH IT, BATCH_JUDGE_TIMEOUT becomes a floor rather than a constant: a batch is judged within 120 s plus 10 ms for each head it carries, because a fixed deadline that a fixed per-head cost can outgrow is the same wall at a larger N; 10 ms is about five times the indexed cost of a head measured here. Tradeoff: the Observer holds about one index entry per anchored TEL event of every KEL it vets, as @2efs0w8j's index already does for issuance, and a very large batch may now hold the drain for longer before it is given up. And unlike the walk, a search does not re-read events below its anchor that the index has already read: an event that was readable, carried no matching seal, and later became unreadable is no longer reached, so the walk's incidental raise there becomes the true, freshly confirmed anchor above it. Every candidate is still read again and confirmed, an unreadable candidate still raises, and an index that cannot extend hands the search to the walk. Re-reading everything below the anchor on every search is the cost this decision removes. Codex raised it as High on the land's fix pass, and two seats from other labs (Gemini, DeepSeek) judged the answer sound.
                      why: >-
                        Measured 2026-10-30 alongside @7jv6je6c for imbu-kel-growth: the remaining 22% of the per-credential growth is keripy's Baser.fetchLastSealingEventByEventSeal, which Tevery._discoverAnchor calls with sn=0 about three times for every issuance (ingesting the rip before the anchor, draining the escrow after it, and ingesting the bup) and which reads every last event of the KEL forward from sn 0, checking every seal of each, until it finds the TEL event's seal, so on an identifier that anchors each credential the walk is the whole KEL (6.7 s per 100 issuances at about 150 events, 60 s at about 1,450). The miss, the rip ingested before its anchor exists, walks everything and finds nothing, so searching newest-first alone would not bound it. Upstream keripy main has the same method and the same caller, so this is not a fork artifact. DECISION: like @3hdhgz66, a runtime replacement of the keripy method until the pin can move, with keripy's own kept for an equivalence test. The replacement keeps, per database and prefix, an index from each event seal (i, s, d) to the sequence numbers whose last event carries it, in sequence order, and the sequence number and SAID up to which the index is built. Each lookup first extends the index over the events written since, so its cost is the events new since the last lookup plus the seal's own entries, not the KEL. It answers exactly as keripy's would: the first sequence number at or after sn whose last event still carries the seal and is fully witnessed, so an event short of toad is passed over and a later one carrying the same seal is found, and a seal of any other shape returns None. A KEL that changed beneath the index is noticed and the index rebuilt: when the last event at the index's high-water mark is no longer the one it recorded, or the latest establishment event now sits at or below that mark, which between them is what a recovery rotation superseding interaction events looks like whether the KEL it leaves is longer or shorter. An ordinary rotation lands above the mark, so it only extends the index; rebuilding on every rotation would make the first anchor after each one walk the KEL again (land hostile pass 1). An event whose body is missing when the index reaches it is held as a gap and read again on each lookup until the body is there, because keripy's walk skips a missing body and would find it once restored (land hostile pass 1). A candidate whose last event no longer carries the seal is skipped, never trusted, and a prefix that is not UTF-8 goes to keripy's own walk. The index lives in process memory, held weakly by the database so it goes when the lockbox closes, and is built lazily on the first search of a prefix, so a process pays one walk per prefix per lifetime. Rejected searching newest-first, which answers a hit quickly but not the pre-anchor miss, and which returns a different event than keripy's when a seal appears twice. Rejected persisting the index in the lockbox, which makes it evidence that can drift from the KEL it indexes and needs a migration, when a rebuild costs one walk per process. Rejected reordering heti's issue so the rip is ingested only after its anchor, which removes one miss but changes crash recovery heti relies on and leaves the other searches linear. Tradeoff: memory grows with the seals of every KEL the process searches, about one entry per anchored TEL event, so a process holding a million anchors holds a million entries; and like @3hdhgz66 it replaces a keripy method at import time, so a keripy change to its semantics must be caught by the equivalence test.

                    A lane that cannot reach its witness backs off on its own clock and costs each attempt O(1) = decision:
                      nid: 3lpr76cd
                      why: >-
                        Found on 2026-11-03 by the witness-kel-growth-2 investigation (finding 3, heti .ignored/witness-kel-growth-2-findings.md) and made by the heti-dead-lane worker of plan imbu-donation without Daniel Hardman, because the worker runs unattended; flagged for his review at the land gate. MEASURED: killing one of three designated witnesses at sn 2,000 with toad 2 still met took the anchor rate from 39 a second to 2 within 25 minutes, and a 60 s cProfile put 56.3 s of 60.7 s in that witness's lane. Three costs multiplied. Every new anchor woke the backing-off lane at once, so it retried at the anchor rate (784 attempts a minute) and its backoff covered only retries it chose itself. Every attempt walked back from the head to the last event the witness receipted (0.48 s a call) and cloned every event since then into a list before the first POST failed (35.6 s of the window). And the clone and the walk ran under the AID lock that anchoring needs. Cost per attempt grew with the outage and attempts tracked the anchor rate, so an issuer's work grew with the square of how long one witness had been down, at any KEL size. THE RULE, refining @2895dm2h: a lane that cannot reach its witness is retried on its own backoff and is not woken by new work, unless the call that owes the work cannot reach toad without it, which is the only case where waiting on the backoff would change a caller's answer. The point a witness must be caught up from is remembered per AID, set when it receipts and when a walk finds it, and checked against the KEL before it is trusted, so a walk happens once per outage rather than once per attempt, and that walk runs in bounded slices outside the AID lock and yields to the loop between them. Missing history is read and posted one event at a time, found by sequence number and cloned at its own first-seen ordinal, so an attempt against a dead witness reads one event before it fails, a returning witness is caught up with every event it missed, streamed, and a recovery that superseded interactions is sent as the KEL now stands. A remembered point found by a walk keeps the SAID read with the receipt that justified it, so a recovery written during the walk sends the lane back to walking (both found by the gemini review seat). Every attempt's work under the AID lock is O(1). Rejected keeping the wake-on-new-work and making each attempt cheap: attempts at the anchor rate are still a busy loop against a dead host, and a witness that hangs rather than refuses holds the lane on a connect timeout per anchor. Rejected never waking a backing-off lane: a caller whose toad needs that witness, as a mint at toad 2 of 2 does, would wait out up to BACKOFF_CEILING for a witness that is already back. Rejected persisting the remembered point: after a reopen one walk recovers it, and the walk is already off the AID lock. Tradeoff: a witness that comes back is found within the backoff, at most BACKOFF_CEILING, rather than by the next anchor, when toad did not need it.

                      children:
                        A walk knows a witness's receipt index above the latest establishment event from the key state = decision:
                          nid: 4jwqdpn2
                          why: >-
                            Found on 2026-11-05 by keri-bench's bench-stock-2 (KERI-006c 40,000 window, imbu bb6ac45, heti a830fcd) and made by the restart-loose-ends worker of plan imbu-donation without Daniel Hardman, because the worker runs unattended; flagged for his review at the land gate. MEASURED: after the issuer was killed and restarted, credential c000094 was anchored 2.8 s after it was accepted and then waited 25.4 s for receipts, and the next two were anchored together at the instant it was witnessed, because anchors queue behind the one awaiting toad. Every witness was up and current throughout, and the 4 requests the proxy refused while the issuer was down never reached it, so there was nothing to catch up. The cost was @3lpr76cd's walk. A reopened lane remembers no point, so it walks, and the walk could not attribute a receipt to a witness until it reached an establishment event, since only that event's stored set says which index is the witness's. The issuer had never rotated, so each of three lanes read about 40,000 events down to inception: the walk cost the distance to the last rotation, not the gap, which falsifies the premise on which @3lpr76cd rejected persisting the remembered point. THE RULE: above the latest establishment event the set in force is the key state's own, so the walk takes the witness's index from it at the start and stops at the first event holding that index. A current witness is found in one read whatever the KEL's length, and a witness behind by n events in n. The key state is trusted for this only when the walk starts no higher than one past its head, because above the head after a recovery the events may be a superseded branch under another set, and only when the latest establishment event reads with the SAID the key state records. An unreadable event withdraws it, as it already withdraws every index read above it (land p3.1). Below the latest establishment event the walk is as before. Rejected persisting the remembered point per witness, the alternative @3lpr76cd weighed: it adds a store that must be kept consistent with the KEL across recoveries, and still walks the whole KEL on the first restart after an upgrade and for every witness newly designated, while the seed needs nothing stored and costs the gap in every case above the last rotation. Tradeoff: an identifier that rotates often gains nothing, because its walks were already short; one that never rotates, which is every issuer imbu runs, gains everything.
                A lockbox learns other AIDs by resolving OOBIs, over plain HTTP = decision:
                  nid: 6rhk39t8
                  why: >
                    ONE MECHANISM, TWO CALLERS. An AID is not an address. heti cannot send an event
                    to a witness it has only been named, and it cannot begin the consume half's
                    gather at a counterparty it has only been named either, so both needs are the
                    same need: fetch what an OOBI serves, verify it, and write what it establishes
                    into the lockbox. Originally written for witnesses alone and generalised
                    2026-08-12 when imbu asked for the counterparty case — a home's metadata names
                    the controller AID that created it, and reaching that controller needs the
                    address book to say how to reach it and how sure we are (imbu@p3t7mz).
                    THE RESOLVER IS PLAIN HTTP, not keripy's Doer-based Oobiery. Measured
                    2026-08-12: GET /oobi/<aid>/controller against a keripy witness returns 1310
                    bytes of CESR — the AID's own inception plus its signed end-role and loc-scheme
                    replies — and parsing that into the lockbox's database makes fetchUrls answer.
                    That is the same unauthenticated-read trick @pskhoz found for the consume half,
                    on a second endpoint, so discovery needs no keystore and no bridge even though
                    submission does. Only /oobi/<aid>/<role> is accepted: the bare /oobi
                    self-introduction, the .well-known form and a data OOBI naming a SAID either do
                    not say whose they are or are not about an identifier at all, and guessing
                    between them is how the wrong key state gets learned.
                    WHAT RESOLUTION ESTABLISHES, AND WHAT IT DOES NOT. It establishes the AID's key
                    state by replaying the KEL that came back, and it accepts an endpoint only when
                    the designation is signed by that AID's own controller — both of which are
                    keripy's checks, over heti's own database, so heti reports only what it computed
                    (@lg5q7y). It establishes NOTHING about who is behind the identifier. So a
                    resolved contact arrives with `confirmed` false and heti has no code path that
                    sets that flag without a human act: the gap between proved and guessed is where
                    a man in the middle lives, and the source is blunter still — "never automate the
                    verification of the proof" (papers/oia.md:86). This will look like a missing
                    feature to whoever writes the caller, and it is not one.
                    TWO VERBS OVER THE ONE MECHANISM, because what they produce differs and so does
                    what a failure means. learn_witness returns an AID and exists to make a
                    designation possible; add_other returns an OtherFacet and puts an entry in the
                    address book. A witness is not a facet — it is non-transferable, it has no
                    KEL to extend, and it is nobody's counterparty — so folding them into one call
                    would need a union return type to say so.
                    MINT REFUSES A DESIGNATED WITNESS WITH NO KNOWN ENDPOINT, before any event
                    exists (e.state.missing.endpoint.f). Rejected reporting it as unreachable after
                    inception, which was the other arm of that open question. The witness set is
                    written into the inception event and is therefore permanent, so a set containing
                    an address heti has never had is a defect the caller can fix in one line before
                    minting and can never fix afterwards without a rotation. Refusing early is also
                    the only reading that keeps "never a silent zero-receipt success" true in the
                    case that matters — every witness unknown, toad unreachable by construction.
                    Rejected the narrower rule "refuse only when toad becomes unreachable", which
                    would let a three-witness set quietly become a two-witness set.
                    RE-RESOLVING UPDATES AND NEVER DUPLICATES, and the changed-endpoint case — which
                    is exactly where an attacker would push — needs nothing extra, because it is
                    already the hardest thing in the exchange. An endpoint designation is a reply
                    signed by the subject's own controller, ordered by keripy's BADA rules, so an
                    attacker who can change it can already sign as that AID and heti's address book
                    is not the thing to defend. What re-resolution must NOT do is touch `confirmed`:
                    a human confirmed who is behind an identifier, not where it was reachable last
                    Tuesday, and silently clearing that on an authorized address change would train
                    people to re-confirm without thinking.
                    ERRORS REUSE THE CONSUME HALF'S. An OOBI that answers with a KEL for a different
                    AID than it names raises e.state.missing.kel.r, not a format error and not a new
                    leaf: @wrhnq3 already ruled that evidence about the wrong AID is a relevance
                    condition, and the fact from heti's side is the same one — I have no key history
                    for the identifier you asked about, and better material is the remedy. An OOBI
                    that does not answer is e.env.oobi.timeout.r. Adding an AID that is already one
                    of this lockbox's own facets is e.state.conflict.facet.mine.f: a facet is mine
                    or theirs and never both, and the entry that would result is a party filing
                    itself in its own address book as a stranger.
                    THE ADDRESS-BOOK WRITE TAKES THE ENVIRONMENT-WIDE LOCK, which is a third answer
                    beside @6gd83l6k's two. It is not a per-AID mutator — the AID is somebody
                    else's and heti holds no keys for it — but the parse writes through the shared
                    Kevery and the environment-wide kevers map, which is the second of the two
                    places @6gd83l6k found keripy breaking per-AID independence. So the coarse lock
                    is the correct one here rather than a concession.
                    Tradeoff: minting is a two-step ceremony — resolve each witness, then mint — and
                    a caller restoring a lockbox from backup must re-resolve endpoints that the
                    inception event already names. heti could seed those from the event and does not,
                    because an endpoint learned from the controller's own designation would be
                    unsigned by the witness it points at.
                  children:

                    Resolution corroborates across the witness set the key state it just proved = decision:
                      nid: 7xvdw8yv
                      why: >
                        THE ASYMMETRY THAT FORCED THIS. The consume half pools a watcher set and
                        counts sources against a threshold (@oiuds2, @3j4skx), while resolution above
                        fetched ONE URL and took what it established. So heti wrote a contact into its
                        address book on weaker evidence than it demands before believing a signature
                        from that same contact — and the address book is precisely where a later
                        gather begins, so the weaker step came first. Correcting the direction is the
                        whole of this node.
                        TWO PHASES, BECAUSE THEY LEARN DIFFERENT THINGS. The bootstrap fetch from the
                        URL the caller was given is the only step that can teach an ENDPOINT at all:
                        loc-scheme and end-role are replies signed by the subject, and for an AID heti
                        has no address for there is nowhere else to ask. Corroboration then re-asks
                        the witnesses the PROVED state designates. Rejected pooling in a single phase,
                        which is not merely worse but impossible — the set to pool across is unknown
                        until a first answer has been replayed.
                        THE THRESHOLD IS THE CONTROLLER'S OWN toad, never a number heti picked. The
                        witness tally IS the controller's declared threshold of accountability
                        (kswg-keri-specification spec/spec-body.md:1849), so demanding more would be
                        heti imposing a posture @0wrjurj0 already refused to let it hold, and
                        accepting less would ignore the only statement on the subject that is signed.
                        THE THRESHOLD COUNTS ANSWERS, NOT VOTES, and the difference is the whole
                        design. keripy already refuses an event that has not reached toad — receipts
                        travel with the KEL and a short event escrows — so the state adopted is fully
                        witnessed BY CONSTRUCTION and needs no second opinion about its validity.
                        What replay cannot see is a witness that WITHHOLDS a rotation it has receipted,
                        and pooling defends that by union rather than by ballot: one honest witness
                        supplying the rotation is enough to adopt it (@3j4skx — the highest-sn state
                        valid on its own evidence, and a laggard never outvotes it). So the threshold
                        asks how many designated witnesses CONTRIBUTED evidence at all, which is the
                        quantity that actually bounds omission: to hide a rotation an attacker must
                        control every witness that answered. Rejected requiring toad witnesses to
                        AGREE on the final state, which buys nothing — a laggard conceals nothing an
                        answering non-laggard has not already revealed — and reintroduces exactly the
                        propagation-window outage @3j4skx priced and refused. Who agreed and who
                        lagged is still REPORTED, and gates nothing.
                        SO IT GETS ITS OWN LEAF, e.state.pending.corroboration.r. Reusing
                        e.state.pending.agreement.r would put two different quantities under one
                        code — that one counts sources that reached the SAME STATE, this one counts
                        designated witnesses that ANSWERED — and its wording ("not enough sources
                        agree") would then be false wherever it fired here. PENDING_WITNESS's hint
                        already warns that a witness quorum and a source threshold are different
                        quorums; there are now three, and naming the third is cheaper than blurring
                        two. Minting is free at v0.0.0 (@60sgyvuq).
                        THE CARVE-OUT IS STRUCTURAL, NOT AN EXCEPTION. A witness is non-transferable,
                        its KEL is trivial, and it designates no witnesses of its own, so its toad is
                        0 and there is nothing to corroborate across; learn_witness therefore stops
                        after the bootstrap, and so does any transferable AID that designates no
                        witnesses. Rejected requiring one corroborating source universally, which
                        would leave heti unable to learn a witness at all — the first thing it must do.
                        A STALE OOBI IS NOT AN ERROR, AND THIS IS THE CASE THE DESIGN IS FOR. A
                        rotation may amend the witness set (spec-body.md:1849), so the witness named
                        in an OOBI need not still be one — the KEL is what proves whether it is, and
                        it can only be read after that witness has answered. So the EID is parsed and
                        used to decide whether the bootstrap answer COUNTS toward toad, and never to
                        refuse. Rejected refusing an OOBI whose EID is absent from the proved set,
                        which would make every written-down OOBI expire at the controller's next
                        rotation and would punish a verifier for somebody else's lawful act.
                        CANONICAL OOBIS ARE PLURAL, AND NOW LOAD-BEARING. _oobis_for already derived
                        one per witness in the proved current state rather than remembering the
                        bootstrap URL alone; what changes is that the derived set is fetched FROM
                        rather than merely reported.
                        ONLY A WITNESS CAN PUBLISH ITS OWN ADDRESS, which bounds all of the above
                        and was measured rather than reasoned to (2026-08-13, three keripy witnesses
                        behind relays). An OOBI response carries whatever loc-scheme replies its
                        server happens to hold, and a witness does not hold its peers' — asked for
                        the witness ROLE, a witness answered with its own address and its
                        co-witnesses' only where it had previously resolved them. So a controller
                        that rotates onto a witness the resolving party has never heard of leaves
                        that witness unreachable, and no amount of asking the others fixes it. heti
                        asks the best-informed hosts it has — the witnesses that already corroborated
                        the CURRENT state, since each demonstrably holds it, with the bootstrap host
                        as the last resort — and where that still falls short it REFUSES AND NAMES
                        THE WITNESS rather than writing the contact down on the word of the ones it
                        could reach. Rejected treating an unreachable witness as absent from the set,
                        which would let a network partition silently lower a controller's declared
                        threshold. The remedy is a caller act, not a retry of this one, so the error
                        says which OOBI to go and get.
                        CROSS-WITNESS DUPLICITY FALLS OUT FOR FREE. Absorbing several witnesses'
                        answers into one database makes db.ldes the same fork record the consume half
                        reads. A fork visible only ACROSS witnesses cannot appear in any single
                        witness's answer, so the old shape could not have detected it at any effort.
                        AND THE RESOLVER STOPS BEING PROMISCUOUS. lax=True left the /ksn/{aid} reply
                        route able to accept a key state notice from an untrusted source — the one
                        thing @lg5q7y refuses to treat as an answer. Nothing in heti reads knas, so
                        nothing unsound shipped; the mode was simply wider than the job, and lax=False
                        matches what the consume half's own replay already uses.
                        Tradeoff: resolving one contact now costs up to toad+1 round trips instead of
                        one, and a controller whose witnesses are partly down cannot be added to an
                        address book at all rather than being added on a single witness's word. That
                        is fail-closed in the same direction @0wrjurj0 chose for minting, and the
                        retryable code says which way to push.
                        AVAILABILITY FOLLOW-UP (2026-09-25): after a first successful resolution,
                        the verified KEL and signed witness endpoints already give refresh more than
                        one place to ask. If the stored introducer times out, try the other
                        designated witnesses' OOBIs under one overall deadline, dividing the
                        remaining time so one silent host cannot consume it all. Credit only an
                        answer that establishes the named AID. If none answers, keep the existing
                        retryable OOBI refusal; never infer a new state from an endpoint alone.
                      children:
                        ? Resolving a KEL heti already holds replays only what is new, and a first resolution replays in deadline-bounded steps = decision
                        : nid: 557x8ypw
                          why: >-
                            Measured 2026-10-31 for heti-consumer-kel (plan keri-adoption), from keri-bench's bench-targets-2 finding: at heti 1ae3590 holders, verifiers and the Observer missed _resolve_other's 10 s deadline once an issuer's KEL passed roughly 700 events, so an office day verified 13 of 100 sampled revocations. The witness fetch is not the main cost. With three in-process witnesses at toad 2, refreshing a contact took 3.2 s at 200 events, 8.8 s at 400 and 26.5 s at 800, and a profile of the 400-event refresh put 20 of its 21 s in heti's own replay. Each answer was replayed once in a scratch database by establishes() and again into the lockbox, and keripy handles an event it already holds as a likely duplicate whose fetchEstEvent walks back to the last establishment event, so re-absorbing a held KEL of n interaction events costs O(n²) database reads, paid again for every corroborating witness. The replay is synchronous, so it also stalled every other coroutine in the process, which is how concurrent fetches in the Observer timed out. DECISION: before keripy sees an answer, heti frames it message by message (the version string sizes the body and the CESR attachment group counts the attachments) and drops every key event, of a prefix that is not the lockbox's own, whose SAID the lockbox has already accepted at that sequence number. What is left goes to keripy as before: new events, superseding events, replies, and anything heti cannot frame, which passes through unread. For an identifier the lockbox already holds, an answer counts toward corroboration when it carries the identifier's inception and every event it carries for it is in the lockbox's KEL after replay; that replaces replaying it alone. The rule is stricter than establishes(), since an answer whose later events keripy rejects no longer counts, and it gives a replaying attacker nothing that replaying the genuine KEL did not already give. First resolution stays one keripy replay of the whole KEL, about 2 ms an event here, and is bounded three ways: by FETCH_CAP on the bytes, by happening once rather than once per witness, and by replaying in steps that check the deadline and yield to the event loop between them. A KEL too long for one deadline raises e.state.pending.replay.r with what was replayed kept, and a retry resumes from there rather than starting again, because the kept events are skimmed. Measured on a prototype: a 3,000-event KEL first-resolved in 6.2 s and then refreshed in under a second. Rejected fetching only the events past the held sequence number through keripy's /query?typ=kel&sn=, which a stock witness serves: it returns every event at or after sn from kels, so a recovery rotation below the held head stays invisible until the controller's new branch grows past it, and a verifier holding an attacker's interaction events would go on accepting them. Rejected raising the deadline, which moves the cliff rather than removing it. Rejected subclassing Kevery to skip held events, which still pays keripy's parse of every message (about 1 ms each, measured) and binds heti to a keripy-internal signature. Tradeoff: every refresh still downloads and frames the whole KEL from each witness it asks. That is linear and cheap for the consumer (framing costs about 20 µs a message) but not free for the witness, whose cost of serving it is witness#43's. An event skipped as held brings no new signatures or receipts with it, which matters only for the lockbox's own identifiers, and those are never skipped. A first resolution cut short leaves a partial key state for an identifier that is not yet a contact, which no verify reads, because verify requires a contact, until a retry completes it.
                          children:
                            ? A refresh asks each witness only for what it first-saw past heti's cursor, and the Observer reuses an observation within recency = decision
                            : nid: 6nwugfvw
                              children:
                                A witness with no cursor is asked from the held head, and only a broken opening costs a whole answer = decision:
                                  nid: 2vdu69r6
                                  why: >-
                                    Measured 2026-11-03 for witness-kel-growth-2 (plan imbu-donation), on keri-bench f238fed with every witness request logged by caller (heti .ignored/witness-kel-growth-2-findings.md, section 4). On heti 1e6839bc the Observer fetched the issuer's whole KEL through /oobi/<aid>/witness/<eid> 45 times by 19,823 credentials, 534 MB from one witness, the largest 14.9 MB built in 9.4 s; on 3a8b1ccb, whose diff does not touch this path, the trigger did not happen in 19,500. @6nwugfvw's cursor existed only after a whole answer had completed, and three things threw it away or never made it. A cursor query that failed for any reason, a client-side timeout included, popped the cursor and asked the whole OOBI with what was left of the deadline. A witness heti had never been answered by, which under toad 2 of 3 is the third witness every time it is asked, had no cursor, so its first ask was whole. And cursors live in memory, so every process restart started every witness whole. Once a KEL is past about 14,000 events a whole answer cannot finish inside its share of the 10 s refresh deadline (_resolve_other divides what is left among the candidates), so the cursor it would have placed is never placed: every later refresh asks for the whole KEL again, the witness builds it, the client abandons it, and @6nwugfvw's original wall returns. DECISION: when heti holds the contact's KEL and has no cursor for a designated witness at one of its own endpoints, it asks that witness from the held head, fn = the held sequence number, exactly as if it held a cursor with count = sn + 1 at the head event. For an undisputed KEL a witness's first-seen ordinal equals the sequence number, and the opening check already proves or refutes that per answer: an answer that opens with the held head is taken as a cursor answer and places the cursor; one that does not, an empty one included, is the break @6nwugfvw already handles, and only then is the whole OOBI asked. A query that fails to arrive leaves the cursor where it was and is reported as that witness not answering, without asking the whole OOBI of the same host in the same breath. An answered refusal of the query route itself, 404, 405 or 501, is a fact about that witness rather than a failure to arrive, so it is asked its whole OOBI as before, having no better answer; nothing else falls back. Credit is unchanged: a seeded answer counts under @6nwugfvw's cursor rule and @9h5punc5's verified-bytes rule, which credit nothing a responder could not already earn by serving the genuine head event from an established cursor or the genuine KEL whole; neither proves the witness holds the history below the opening, and corroboration still needs toad of them. Rejected keeping the drop-on-failure and only enlarging the fallback's share of the deadline: at the measured 0.6 ms an event no share of 10 s survives a KEL past about 16,000 events, and the answer would still be built in full on every retry. Rejected persisting cursors across restarts: it fixes the restart case only, and a cursor the held KEL can rebuild at no cost needs no store. Tradeoff: after a recovery rotation the head's first-seen ordinal is past its sequence number, so the first seeded ask of each witness misses its opening and is answered whole once, after which the cursor it places is right; and a witness that is behind heti's head answers a seeded ask with nothing, which costs that witness one whole answer, as an empty cursor answer already does.
                                  children:

                                    ? A cursor answer that misses is asked by sequence number, and a refresh credits only the verified prefix up to the held head = decision
                                    : nid: 6x6gfmql
                                      why: >-
                                        MEASURED 2026-11-05 by keri-bench bench-stock at 40,000 credentials, from the Observer's restart (@9kkwzny9): one witness, behind the held head because its store was full, answered the seeded ask from the head with nothing, and @2vdu69r6 read that as a break in its log and asked it for the whole KEL, about 100 MB, which could not finish in its share of the deadline. The other two answered with the head and the issuer's next event, which was short of toad and sat in partial-witness escrow, and @9h5punc5's rule that every event an answer carries be in the KEL after replay refused both. No answer was credited and the refresh failed, though no witness had said anything that contradicted what was held. The plan's PM (imbu-prj) ruled on both halves on 2026-11-05. AN EMPTY OR MISMATCHED ANSWER TO A CURSOR IS NOT BY ITSELF A BREAK. The witness is asked by sequence number from the cursor's event, which keripy's stock query serves and which does not depend on first-seen order. An answer that opens with that event is used as a cursor answer and the cursor is placed again from the held head next time, since first-seen order is what is in doubt; a witness that holds no event at that sequence number is behind heti and has nothing to add, so it counts as not having answered and nothing whole is asked of it. Only a witness that answers by sequence number with some other event, or refuses that query, is asked for its whole OOBI. A REFRESH CREDITS ONLY THE PREFIX KERIPY VERIFIED, UP TO THE HELD HEAD. An answer is credited when it carries the event at the head heti held before the answer was replayed, every one of its events at or below that head is in the KEL, and, for a cursor answer, it is nothing but the identifier's key events in bytes heti can frame. Events beyond the held head, accepted or escrowed, neither credit nor contradict: an escrowed one is a witness ahead of the controller's toad, which says nothing against what is held, and an accepted one has already passed keripy's own threshold. An event at or below the head that is not in the KEL is a contradiction and the answer is not credited, and duplicity is still read after the gather as before (@d6gxvs). A refresh never succeeds on held state alone: an answer that does not reach the held head is not credited, so toad witnesses must still each show heti its head. Rejected crediting a refresh that no witness contradicts, which would let a lockbox whose witnesses are all unreachable report a fresh observation. Rejected crediting events past the head that keripy escrowed, which would let one witness's word stand for a threshold. Put before a non-Claude panel seat before it lands, as the PM required.
                              why: >-
                                Measured 2026-11-02 for witness-kel-growth (plan imbu-donation), from keri-bench's bench-targets-2: past about 22,000 events in one issuer KEL the 40k fill fell from 1.4 to 0.3 credentials a second, and one of three witnesses held 8.4 GB while its siblings held 156 and 85 MB. @557x8ypw named the cause it left open: every refresh still downloads the whole KEL from each witness it asks. A witness builds that answer synchronously in its one hio scheduler, at about 1.0 KB and 0.45 ms an event on this pin (2.33 MB in 1.03 s at sn 2,300), so one full fetch reaches the 10 s refresh deadline near 22,000 events. Past it the client gives up and asks again while the witness is still building the abandoned answer, those pile up three copies each, and glibc keeps the high-water mark: in a reproduction, 60 abandoned fetches doubled one witness's anonymous memory and 60 completed ones changed nothing. The Observer refreshes its issuer for every registry batch and asks the first designated witness first, which is why one witness out of three grew. With anchoring alone all three witnesses stayed at 152 MB to sn 10,125 at a flat 50 anchors a second; with one Observer-style poller the first reached 665 MB and the fill halved by sn 6,600. DECISION, in two parts approved by the plan's PM (Q-ERZE). FIRST: keripy's GET /query?typ=kel takes an fn parameter, the first-seen ordinal to start from, and serves clonePreIter(pre, fn=fn). heti carries it in keripatch, so heti's demo witnesses and anything that imports heti serve it now, and the same change goes on a bakobo/keripy branch off upstream main with PR text for Daniel. heti keeps, per contact and per designated witness, how many of the contact's events that witness has served it in first-seen order that heti accepted, and a refresh asks that witness from there. First-seen order is append-only on a witness, so a superseding recovery rotation is first-seen after everything it supersedes and is delivered through the cursor; that is the property the sn cursor @557x8ypw rejected lacks. The cursor advances over the longest accepted prefix of an answer and stops at the first event keripy did not accept, so an event escrowed short of its receipts is asked for again. An answer counts toward corroboration as @557x8ypw's rule says when it carries the inception; one asked from a cursor counts when every event it carries for the contact is in the lockbox's KEL after replay, an empty one included, which is no more than a withholding witness could already do with the whole KEL and is defended the same way, by union across toad witnesses. A witness that ignores fn answers with the whole KEL, which carries the inception and is judged as before, so a stock witness needs no detection. A failed cursor fetch falls back to the witness's OOBI within the same share of the deadline. A cursor is set only from an answer fetched at an endpoint the witness's own signed loc-scheme names, so a host that only claims to speak for a witness cannot place one. Cursors live in memory: after a restart the first refresh of each witness is a full one, which is what every refresh cost before. SECOND: the Observer judges a batch against the issuer KEL it holds when that observation is within recency, and refreshes only when it is older or when the held KEL does not yet carry the chain's anchor (keripy's MissingAnchorError). recency already bounds what any verify accepts, so this changes how often the Observer asks and not what it accepts. Rejected the sn cursor, for @557x8ypw's reason. Rejected parsing the first-seen couples out of each attachment group to read the witness's ordinals: counting the contact's events in an answer gives the same number for an honest witness, a dishonest one can only move its own cursor, and it keeps the framing @557x8ypw already trusts. Rejected persisting cursors in the contact record: Organizer fields are the user's address book, and a lost cursor costs one full fetch. Rejected only the Observer change: it divides the rate of full fetches but leaves each one O(KEL), so the wall moves. Tradeoff: a witness that first-saw an event heti will never accept, such as a stale interaction it received after heti took the recovery from another witness, holds that witness's cursor there, so its refreshes cost the tail from that point; that is linear in what followed a recovery, rare, and correct. The witness still builds each answer in three copies (tick for keripy). Building on a 1:1 count means a witness that skips an event in clonePreIter makes heti ask for more than it needs, never less. REVISED 2026-11-02 after the land's first hostile pass (codex), on three findings it reproduced. A witness restored from a backup can first-see a recovery at an ordinal below heti's cursor, so a cursor that only counts never asks for it; and an empty answer from a cursor, a 204 included, was credited as nothing new. So a cursor holds the count and the event heti accepted last from that witness, a refresh asks from one before the count, and the answer must open with that same event. One that does not, an empty one included, is a break in that witness's log: heti drops the cursor and asks for the whole OOBI in the same share of the deadline. An answer from a cursor therefore always carries at least the event it was asked to open with, and an empty one is never credited. And the Observer's held shortcut ignored the lockbox's key-state policy: under a plan that asks only a watcher, a held instant left by an earlier witness gather accepted a chain no watcher had seen. The shortcut now applies only when the plan for that issuer includes UseHeld, which is the only plan under which a held observation is acceptable at all. Narrowed again after the fix pass (codex): a plan that asks a watcher before UseHeld, such as sedi's G8 plan, would have been shortcut past the watcher, which may report a fork the held KEL does not show. The shortcut stands in for a witness gather and nothing else, so it applies only when every step before the plan's first UseHeld is AskWitnesses, which the default plan is; any plan that consults a watcher first keeps consulting it. WITHDRAWN 2026-11-02, the whole second part (Q-QV2J, the imbu-donation PM). Two panel seats from other labs (DeepSeek, Gemini) refuted the premise it was approved on: under the default plan UseHeld runs only after AskWitnesses fails retryably, so a verify with reachable witnesses always gathers and takes up a recovery at once, while the shortcut accepted against held state first and could pass, for up to one recency, a TEL head anchored in a branch a recovery had superseded. The sentence above that says this changes how often the Observer asks and not what it accepts is false. The Observer gathers for every batch again, as before this node; the first part, the per-witness cursor, is what makes that gather cheap (refresh median 0.51 s at sn 6,000 against 10 s before), which leaves the shortcut nothing to buy.
                            An answer is credited only for events whose bytes are the ones keripy verified = decision:
                              nid: 9h5punc5
                              why: >-
                                Found 2026-11-02 by codex's hostile pass on imbu's land of the heti pin, defended there by the author as not a defect, and refuted by two panel seats from other labs (DeepSeek, Gemini); reproduced at heti 1e6839bc (F-B3DT). @557x8ypw drops a key event before keripy sees it when its CLAIMED prefix, sequence number and SAID name an event the lockbox holds, and @557x8ypw's credit rule (_agrees, and @6nwugfvw's _credits) reads those claims. Nothing verified the claim, so a body of about 90 bytes with no keys and no signatures, {t: icp, d = i = <aid>, s: 0}, was dropped and credited as a corroborating answer: a self-addressing inception's SAID is the AID, which is in the URL being asked. Anyone able to answer at toad designated witness URLs, a plain-HTTP path or a stale host, could make a refresh succeed on stale state while the real witnesses held a rotation. Before @557x8ypw a corroborating answer had to establish the identifier in a scratch replay, so the bar was holding the genuine signed bytes. @557x8ypw's reasoning, that crediting a held event gives an attacker nothing that replaying the genuine KEL does not, was true only of genuine bytes and was applied to claims. DECISION: an answer is credited only for events whose bytes are the ones keripy verified. A key event is dropped as held only when its body is byte-identical to the lockbox's own copy under that prefix and SAID (db.evts); one that claims a held SAID with other bytes goes to keripy, which refuses or ignores it. After replay, every key event the answer carried that was not dropped is checked the same way, and one whose body is not byte-identical to what the lockbox now holds under its SAID counts as not accepted, so _agrees, _credits and the @6nwugfvw cursor all fail on it: an answer stops counting the moment one of its events is not the verified one, which also closes the case of a forged body claiming the SAID of a genuine event another witness supplied, or an escrow released during the same replay. Signatures are not required of a dropped event, because the lockbox's copy under the same SAID already carries verified ones and the body is the event; the bar is therefore holding the genuine event bytes, which is where it stood before @557x8ypw. Rejected verifying each answer's SAIDs by recomputing digests (SerderKERI verify=True): it binds a body to its SAID equally well but costs a saidify per message on every refresh, where a byte comparison against a record already in hand costs a read. Rejected restoring the scratch replay of every answer: that is the quadratic cost @557x8ypw removed. Tradeoff: a skim now reads each held event's stored body once, which on a whole-KEL answer is one database read per event, and an answer whose witness re-serialises an event body differently from the bytes the lockbox first accepted is no longer skimmed or credited; keripy stores and clones the bytes it received, so an honest witness does not do that.

                    The address book holds a non-transferable AID by alias, with nothing to resolve = decision:
                      nid: 93zcwvcs
                      why: >-
                        @6rhk39t8 gives two verbs over one mechanism -- learn_witness returns an AID and makes a designation possible, add_other returns an OtherFacet and puts an entry in the address book -- and both begin at an OOBI. There is a third case needing neither. A NON-TRANSFERABLE AID IS ITS OWN PUBLIC KEY, so there is no key state to learn and nothing an OOBI could establish that the identifier does not already carry; writing one down under an alias is sound with no resolution at all, and an endpoint becomes a separate optional fact about it rather than a precondition for knowing it. NOTHING KEYS OFF 'IS A WITNESS'. Non-transferability is a property of AIDs and not of witnesses -- a person's own throwaway identifier has it too -- so a mechanism reserved for witnesses would be wrong in the same way @6rhk39t8's own first draft was: written for witnesses alone, then found to be the general case. Recorded because an earlier reading of that node's 'a witness is not a facet' took it as a prohibition on aliasing one. It is not: it argues that folding two verbs into one call would need a union return type, which is a claim about return types and says nothing about who may be named. Daniel corrected that reading on 2026-08-22. CONSEQUENCE FOR DESIGNATION: a witness becomes nameable to mint --witness and rotate --add by its alias through _designated's existing alias-or-prefix path, which fails today only because a learned witness leaves no address-book entry to answer with. WHAT THIS DOES NOT CHANGE: confirmed stays false and stays a human act (@6rhk39t8, @9ezdh7cn). An AID that carries its own key proves what it signs and still says nothing about who is behind it, and the gap between proved and guessed is where a man in the middle lives.
                    A role-less OOBI is read as an identifier's, and a document mistaken for one is named = decision:
                      nid: 9kvpvtr5
                      why: >-
                        Decided with Daniel 2026-10-01 (tick 6cbj). keripy disagrees with itself about /oobi/<x>: its server mounts the path and serves that AID's KEL (end/ending.py:632), while its client reads a role-less path as a DATA OOBI naming a document's SAID (app/oobiing.py:460-473). heti's identifier door (_aid_in, behind add_other and learn_witness) had taken the server's reading silently while its docstring claimed to refuse the form. It now takes the server's reading on purpose, because that form is what a keripy witness actually serves, and refusing it would break a URL that works. Schemas keep their own door, resolve_schema, and the two stay separate because their answers are trusted for different reasons: an identifier's by replaying its KEL and verifying its signed replies, a document's by its SAID reproducing from its own bytes. A combined resolve would have to guess which it held before judging it, which is the guess keripy's client and server disagree on. What changes is the explanation when the guess is wrong. When a role-less OOBI establishes nothing, heti checks whether what came back is a schema whose SAID is the segment the path named; if so it refuses outright as a data OOBI and points at resolve_schema, and otherwise it says the OOBI may name a document, retryably, since an identifier not yet fully witnessed also establishes nothing. The schema door mirrors it: a path of the form /oobi/<aid>/<role> is an identifier's by every reading and is refused by name before anything is fetched. Rejected requiring a role, which makes the docstring true by breaking a working form. Tradeoff: a role-less OOBI that establishes nothing costs a schema parse of the answer before the refusal, and bakobo/merti, whose adapter mirrors this parser, should follow.
                    A deployment states which addresses heti may reach, once, on the lockbox = decision:
                      nid: 7kp370s5
                      why: >-
                        Answers tick 26cy, and its 2026-08-18 escalation that named the seam: heti reaches URLs somebody else chose in three places -- every OOBI and schema GET through lockbox._fetch (learn_witness, a contact's bootstrap and refresh, corroboration's _ask_witness and _learn_where_witnesses_live, resolve_schema), the courier's PUT and POST (@2lgh9zx2), and receipting's hio requests to a designated witness (witnessing._reach). In every case the host comes from a loc-scheme reply signed by whoever controls a witness AID, so an attacker who generates the keypair chooses it, and the courier puts a caller's body on the wire where OOBI resolution only GETs. CHOSEN: ONE KEYWORD-ONLY egress= ON Lockbox.create AND Lockbox.open, A CALLABLE TAKING THE URL heti IS ABOUT TO REACH AND RETURNING True TO PERMIT IT, consulted before any byte is sent on all three paths, and held by the lockbox so the courier and receipting read the same policy rather than each taking their own. Only the value True permits, so a policy returning something merely truthy fails closed; an exception from the policy propagates unchanged, since a bug in a deployment's own code is neither a refusal heti can name nor a permission, and either way nothing is sent. A refusal is EGRESS_REFUSED, e.rule.egress.f -- a norm the deployment enforces, permanent because the same URL under the same policy is refused again. Where a call has one target it raises; where it fans out -- corroboration, a refresh's candidates, a schema's mirrors, a courier send's witnesses -- a refused target is skipped exactly as one that did not answer, and the refusal surfaces only when nothing permitted was left, so a policy naming a deployment's own witnesses still lets a contact introduced from elsewhere refresh through them. Receipting raises at the point _reach already raises NO_ENDPOINT, before any request, and is handed the witness's base URL because hio composes the request paths beneath it. THE DEFAULT IS None, WHICH PERMITS EVERYTHING, i.e. today's behaviour exactly. Rejected default-deny: it breaks every existing caller and every test, all of which reach witnesses on loopback, and @0wrjurj0 already rules that heti is not the layer that knows a deployment's witnesses. Rejected a built-in private-range blocklist as the default, for the reasons the tick recorded and which still hold: DNS rebinding defeats a check on a name, IPv6-mapped and encoded forms multiply what a list must catch, and it breaks the deployments whose witnesses genuinely are private -- most test setups and some real ones. The pinned keripy fork already applies its own checkUrl to the hio receipting path (link-local, multicast and reserved refused unconditionally); heti neither duplicates that on its httpx paths nor disables it. REDIRECTS ARE NOT FOLLOWED, so the policy sees every hop because there is only one: httpx's AsyncClient defaults follow_redirects to False, and every one of these paths calls raise_for_status, so a 3xx is answered as a host that did not answer and its Location is never contacted. A test pins that, because a later client constructed with following on would quietly let a permitted host bounce heti anywhere. NOT ROUTED THROUGH IT, deliberately: observed.RegistrySource, whose URL the caller supplies and which refuses anything but loopback at construction; and the consume half's WitnessWatcher, whose URL its caller constructs it with, which holds no lockbox and may not import the produce half (@r5w4np). TRADEOFFS ACCEPTED. The policy judges a URL, not the address a name resolves to, so a policy written over host names is subject to rebinding unless the deployment pins resolution itself; network egress control remains the honest compensating control, and this seam is how a deployment states its intent to heti rather than a replacement for it. Minting does not pre-check its designated witnesses against the policy, so an event whose witness the policy refuses exists locally unwitnessed -- the same state as any unreachable witness, recovered by retrying under a corrected policy -- because the designation checks in mint, rotation and grouping are three sites for one rule and receipting is the single place every one of them funnels through.
                      children:
                        heti ships a policy that judges the address a name resolves to, and pins the fetch to it = decision:
                          nid: 2pzupjyw
                          why: >-
                            @7kp370s5 gives a deployment the seam and leaves the policy to it, accepting that a policy written over host names is subject to DNS rebinding. imbu cannot accept that: its peer surface resolves an OOBI a stranger names, and resolution then fetches witness endpoints learned from loc-scheme replies that same stranger signed, so with no check heti connects to this host's loopback, a private network or a cloud metadata address on a stranger's say-so (imbu @8dktjkhp, imbu tick 6tme, heti tick 4ma2). imbu decided the check lives at heti's fetch, because a check on the OOBI string cannot see the URLs corroboration learns, and cannot see a name that resolves differently by the time heti connects. A URL predicate alone cannot close that last part, so heti ships the policy rather than leaving every deployment to write it badly. Egress(allow=[ranges]) IS AN ORDINARY @7kp370s5 POLICY: called with a URL, it resolves the host and returns True only when EVERY address the name resolves to is globally routable or inside a range the operator named. Not globally routable means loopback, private, link-local, shared CGNAT, multicast, reserved, unspecified and site-local, and the same ranges reached through an IPv4-mapped, 6to4, Teredo or NAT64 address. These are checked range by range rather than trusted to Python's is_global, which still calls 224.0.0.1 and fec0::1 global and whose tables have moved between releases. A NAT64 or mapped address is judged by the IPv4 inside it, since that is where the packet goes; Python calls all of 64:ff9b::/96 reserved, which would refuse every public witness from an IPv6-only host behind DNS64. Because it is an ordinary policy, every path that asks @7kp370s5's seam uses it with no change. ON THE httpx PATHS IT ALSO PINS THE CONNECTION. When the lockbox's policy is an Egress, lockbox._fetch, the courier's send and fetch, and each receipting lane (lanes.py, which arrived after this node was written and had built its own client) build their clients on the policy's transport, which resolves again at connect time, refuses unless every address passes, and then connects to the address it checked, carrying the name as the Host header and as SNI so TLS still verifies against it. THE POLICY IS ASKED OFF THE EVENT LOOP. The egress= protocol is synchronous and Egress resolves a name with the blocking system resolver, which no timeout bounds, so every path that runs on a loop asks the policy through asyncio.to_thread rather than stalling every other task while one lookup is slow (codex's hostile pass on #55). Rejected making the protocol async: it would break every deployment's existing policy for a property heti can supply by itself. A rebinding name therefore cannot pass with one answer and connect with another. The transport also ignores environment proxies, since a proxy resolves the name itself and would carry the fetch past the check, and it checks per request, so a redirect would be checked hop by hop if one were ever followed. It keeps no connection alive, because its pool is keyed by the rewritten address, and a connection kept for one name would be reused for another name on the same address without that name's certificate being checked. A refusal at connect time is e.rule.egress.address.f, a child of @7kp370s5's e.rule.egress.f because it IS one, and a fan-out passes over it exactly as it passes over the parent. THE ALLOWLIST IS A LIST OF RANGES AND THERE IS NO OFF SWITCH. An operator whose witnesses really are on a private network names those ranges in CIDR form; anything inside a named range passes whatever it is. A malformed entry, including one with host bits set, refuses when the policy is built (e.input.format.egress.range.f) rather than being guessed at. Rejected a boolean that disables the check, which is the shape every guard ends up switched off in. Rejected making the check the lockbox default, for @7kp370s5's reasons, which still hold: heti's own callers hold authority and reach witnesses on loopback. TRADEOFF: receipting reaches witnesses through hio, which this transport does not reach, so it gets the predicate's answer and keeps a window between that lookup and its own connect. Its URLs come from the same loc-scheme replies, so closing that window is worth doing, and it is recorded rather than done here. Only the well-known NAT64 prefix is unwrapped. A network-specific NAT64 prefix (RFC 6052) is a fact about the deployment's network that heti cannot see, and an address under one looks global. A deployment running one owes the same network-level egress control @7kp370s5 already calls the honest compensating control. A second tradeoff is that the predicate resolves with the blocking system resolver, because @7kp370s5's protocol is synchronous; a slow resolver stalls the event loop for that lookup.
                A mutator finishes its own unreceipted prior event or refuses; it never stacks = decision:
                  nid: 0jqunqv7
                  why: >
                    Settles what a mutator does when the facet's own latest event has not reached
                    toad — the plan's open R14, and with it M4 and R16, which turn out to be the same
                    question asked three times.
                    THE RULE. Every mutator first looks at the facet's latest event. If it is short
                    of toad, the mutator drives receipting for THAT event, creates nothing new, and
                    STOPS — returning the key state it settled. If receipting does not reach toad it
                    raises e.state.pending.witness.r and the KEL is exactly where it was. So
                    retrying a rotation that stalled completes the same rotation, and asking for a
                    second rotation while the first is unwitnessed is that same retry wearing a
                    different name.
                    IT STOPS RATHER THAN PROCEEDING, corrected 2026-08-12 when the tests for the
                    plan's R16 row caught the first version of this node. Saying "settle the old
                    event, then do the new work" sounds more helpful and is wrong: a caller whose
                    rotate() raised a RETRYABLE error and calls it again means finish what I asked
                    for, so proceeding turns one intended rotation into two, and the second is a
                    real key rotation nobody asked for. Nothing is ambiguous about when the rule
                    applies, either — a facet's latest event is short of toad only because an
                    earlier attempt left it that way.
                    WHY REFUSE RATHER THAN QUEUE. @0wrjurj0 established that toad is where an event
                    HAS occurred, so an event short of toad has not occurred yet and a successor
                    built on it would be a KEL outrunning its own accountability. Queueing would
                    also give heti something it has nowhere else: state that outlives a call, a
                    background driver to drain it, and a delivery contract for results that arrive
                    after the caller has gone. Rejected on that ground rather than on correctness —
                    a queue could be made correct, and it would be the first stateful subsystem in a
                    library whose every other operation completes or raises.
                    WHY DRIVE THE PENDING EVENT FIRST rather than refusing outright. Refusing outright
                    is simpler and leaves the caller no move except a receipting verb heti would then
                    have to expose, which is a worse surface: it makes the common case — the witness
                    was down for a minute and is back — a thing the caller has to know the name of.
                    Retry-is-resume is also the shape the plan already assumes at M4 and R16.
                    MINT IS THE ONE CASE THE RULE CANNOT CARRY, so heti exposes OwnFacet.publish.
                    A mint that fell short leaves a facet that exists and is owed its receipts, and
                    there is no follow-on mutation to resume it — the caller does not want to
                    rotate, only to finish. This node's first version rejected exposing a receipting
                    verb on the grounds that it would make the common case something a caller has to
                    know the name of; with the mutators resuming by themselves that objection no
                    longer applies, because the verb is reached in exactly one situation instead of
                    every one. It reports a count rather than refusing, since whether falling short
                    matters is the caller's judgment and not heti's.
                    ABANDONMENT IS ITS OWN VERB for the same family of reasons and a stronger one.
                    Rotating to an empty next-key commitment is a one-way door with no undo anywhere
                    in the protocol, so it is OwnFacet.abandon rather than an argument to rotate: a
                    caller cannot reach it by getting a keyword wrong. Afterwards the facet still
                    signs and its key state still says it is abandoned — heti reports and does not
                    act (@tynop7) — and what it refuses is only a mutation it would have to write.
                    Tradeoff: a mutator can spend its whole timeout on an event the caller did not
                    ask about and then refuse, so the slowest possible rotate() is one full
                    receipting round that accomplishes nothing the caller asked for. The alternative
                    spends the same time and gives the caller a KEL it cannot use.

                Delegation is two verbs and an artifact the caller carries = decision:
                  nid: 8vhr5458
                  why: >
                    A delegation is a pair of events in two KELs and neither party can finish it
                    alone (kswg-keri-specification spec/spec-body.md:1609). That is not an
                    inconvenience to engineer around; it is the security property — an attacker who
                    compromises a delegatee's pre-rotated keys still cannot rotate it without also
                    inducing the delegator to seal (spec-body.md:1687). So heti models the ceremony
                    as what it is: the delegatee produces a REQUEST, somebody carries it, the
                    delegator produces an APPROVAL, somebody carries that back.
                    THE CALLER CARRIES IT, AND heti DOES NOT. keripy's own answer is the Anchorer —
                    exn messages through mailboxes, a Poster, a WitnessInquisitor, a standing Doer
                    that polls the delegator's KEL. Rejected all of it. It would commit heti to
                    mailbox infrastructure, to keripy's forwarding layer and to a background loop,
                    for a step whose transport is genuinely the deployment's business: two AIDs in
                    one process share memory, two teams share a ticketing system, two organisations
                    share email. An artifact of bytes serves every one of those and prejudges none.
                    Rejected also a callback or a delegator URL, which is the same coupling wearing
                    a smaller API.
                    THE ARTIFACTS ARE BOTH JUST KEL BYTES, which is what makes this cheap. A request
                    is the delegated establishment event with its controller signatures — keripy's
                    own msgOwnEvent — and an approval is the delegator's KEL carrying the anchoring
                    seal. Genus-pinned, like everything else heti emits (@4ixjgb). Neither is a new
                    wire format heti has to defend, and a delegator can verify a request with the
                    machinery it already has because a request is an event.
                    MINTING A DELEGATED FACET RETURNS IT RATHER THAN RAISING, which departs from
                    @0wrjurj0's "never a silent zero-receipt success" and does so deliberately. That
                    rule governs work heti drives to completion ITSELF: witnessing is heti's to
                    finish, so stopping short of toad is a failure and must read as one. Approval is
                    not heti's to finish at all. An unapproved delegated facet is the only possible
                    outcome of step one of a two-step ceremony, so raising would make the normal path
                    an exception path. It is not silent either: the facet reports approved=False, and
                    every verb that would produce something no verifier could accept refuses while it
                    is false. Rejected raising e.state.pending.approval.r from mint, which reads as
                    "something went wrong" for the case where nothing did.
                    WHAT AN UNAPPROVED FACET REFUSES is everything that would emit a claim the
                    ecosystem must reject: signing, rotating, anchoring, abandoning. keripy accepts
                    a delegatee's own dip locally without approval — locallyOwned short-circuits
                    validateDelegation — so the facet really does have a key state, and that is
                    exactly the trap: it looks ready (@axzxac's landmine, .ignored/produce-handoff.md).
                    A signature under an unapproved delegated AID verifies for nobody, because no
                    validator will establish that AID's key state at all (spec-body.md:1779).
                    Refusing is the difference between a library that fails closed and one that
                    hands out unusable output.
                    SO A DELEGATED ESTABLISHMENT EVENT HAS TWO GATES, not one: the delegator's seal
                    and toad. @0jqunqv7's settle-then-stop rule extends to cover both, unchanged in
                    shape — a mutator finishes what is pending and returns rather than stacking a
                    second act on an unfinished first. Tradeoff: a delegated facet has more states
                    than a root one, and a caller has to hold a request and an approval that a
                    non-delegated caller never sees.

                A delegator checks a request before it seals, and says no in one case = decision:
                  nid: 9uedl5cg
                  why: >
                    The spec puts obligations on the delegator that are not the validator's
                    (spec-body.md:1777), and they are the reason cooperative delegation is worth
                    anything: "the event's delegator MUST first verify the event's Delegatee
                    signatures and witness signatures (if witnessed) before it can accept that event
                    into its copy". A delegator that seals whatever it is handed converts its own
                    KEL into an oracle for somebody else's claims.
                    SO approve() VERIFIES BEFORE IT ANCHORS: the request parses as a delegated
                    establishment event, it names THIS facet as its delegator, its controller
                    signatures verify, and it has reached its own declared toad. All four are
                    checks heti can make from the bytes plus the delegatee's KEL, using the replay
                    it already owns. None of them is policy — they are the spec's MUSTs, which is
                    why they sit here and not behind the seam @3pszqp refuses to build.
                    THE ONE REFUSAL THAT IS A JUDGMENT is the spec's SHOULD NOT: do not
                    auto-approve a delegated rotation whose change to the witness pool is not below
                    the pool's prior threshold. The attack it names is precise — an attacker holding
                    the delegatee's pre-rotated keys issues a rotation that swaps in witnesses it
                    controls, which is how it escapes the local-only protection a witness pool
                    provides. heti cannot tell that from a lawful migration, and it will not ask a
                    caller to tell it either, because a predicate seam here is the one @3pszqp
                    forbids. So heti refuses, with an error that names the remedy: migrate in steps
                    smaller than the prior toad. Rejected approving with a warning, which puts the
                    judgment in a log nobody reads; rejected an override flag, which is a policy
                    seam with a shorter name; rejected ignoring the SHOULD NOT, which would make
                    heti's delegator the weakest link in the arrangement delegation exists to
                    strengthen.
                    A DELEGATOR CAN ALSO FORBID DELEGATION OUTRIGHT, at mint, with the DND config
                    trait — inception-only, so stated then or never, exactly like establishment_only
                    (@0wrjurj0's shape). A validator MUST drop delegated events whose delegator
                    carries it, and keripy enforces that, so what heti adds is the ability to ASK
                    for it rather than any enforcement of its own.
                    Tradeoff: a delegator that genuinely wants to approve a wholesale witness change
                    for a delegatee it trusts out of band has no way to say so, and must ask the
                    delegatee to rotate in smaller steps.

        Keystore-free anchored-verify is a preserved, boundary-enforced posture = decision:
          id: r5w4np
          why: >
            The keystore-free consume half is boundary-enforced from day one — a structural import test
            forbids it from importing keystore/party code — because it is the CONSUMABLE form of
            open-loop verification (imbu@kp5l4o): a third party verifies imbu's assertions from artifact
            + key state alone, without adopting KERI (e.g. calling imbu's API and independently checking
            the answer). Chose to keep the boundary now but GATE the polished, public surface on the
            first real external consumer — rejecting both (a) entangling verify with the keystore now
            (expensive to undo, the Agent-seam lesson) and (b) building a public API for a persona that
            is not yet concrete (YAGNI). Approved-by: Daniel Hardman, 2026-07-24. Tradeoff: the boundary
            is tested from day one even though no external consumer ships in v1.
          children:

            Keystore-free covers published evidence; governed exchange makes the verifier a signer = decision:
              nid: 9c4etmmp
              why: >
                Narrows @r5w4np's scope without touching its boundary. That node says the consume half
                needs no keystore, and this tree has repeated the claim unqualified. It holds for one
                of the two kinds of anchored evidence and not the other.
                THE SPLIT IS PUBLISHED VERSUS EXCHANGED, not produce versus consume. Affidavit-like
                evidence is published to the world and consumable by anyone: replay the KEL, check the
                signature, no secrets required, which is exactly the posture @r5w4np preserves and the
                one open-loop verification needs (imbu@kp5l4o). Credential-like evidence moves only
                under governance, through IPEX, with terms and conditions the recipient must SIGN. So
                verifying a credential makes the verifier a signer, which makes it a party (@86gf883t),
                which means it needs a lockbox. It is a produce-half operation wearing a verify-shaped
                name.
                CONSEQUENCE, stated so nobody reads the posture wider than it goes: the keystore-free
                consume half serves published anchored evidence. A caller who wants to participate in
                credential exchange holds a lockbox, and no arrangement of the import boundary changes
                that. Rejected recording this as a defect in @r5w4np, which it is not — that node's
                reasoning and its structural test are untouched, and the surface it protects is still
                the one a third party re-verifying from bytes actually uses.
                A LOCKBOX DOES TRACK COUNTERPARTY-NESS, and this is the one place that correlation
                is real — not because accountability requires anchoring, which @86gf883t refutes, but
                because signing terms you cannot rotate away from is not something a bare key can do.
                It belongs to IPEX rather than to accountability, which is why it holds here and
                nowhere else.
                Where the IPEX choreography itself lives is still open — the glossary leaves it
                undecided between heti and imbu — and this node does not settle it. It settles only
                that whoever performs it is a party. Tradeoff: heti now has a consume operation that
                is not keystore-free, so "the consume half needs no keystore" can no longer be said
                without a qualifier, and every doc that says it needs one.

            What imbu reached past heti's surface for becomes public API = decision:
              nid: 4z85jxhl
              why: >-
                imbu, heti's first real external consumer, imported six things heti never exported: verifying._acdc, registries.committed_state and registries.ISSUED, verifying.FAR_LIMIT and FAR_BYTES_LIMIT, and observed.RegistrySource. Co-donating both repos makes that a published coupling to private names, which breaks silently on any refactor because nothing in heti knows imbu depends on them. That is the consumer @r5w4np gated the polished surface on, so each becomes public in the shape the surface already promises rather than as a bare re-export. THE PARSER RETURNS A DICT, NOT A SERDER. _acdc hands back a keripy SerderACDC, and @y3f6nk forbids any keripy type on the public surface; imbu reads only the parsed body, so read_acdc(raw=) returns a copy of it and keeps _acdc's refusals (NOT_AN_ACDC for trailing bytes, a non-ACDC ilk, a schema not named by SAID). THE STATE READ IS A REGISTRY METHOD. committed_state takes a lockbox positionally and reads its private reger, so it becomes Registry.state(said=), on the handle that already owns the chain, with Registry.ISSUED and Registry.REVOKED as class attributes. Rejected exporting registries.ISSUED at package level, because produce already exports credentials.ISSUED, a credential's ROLE, whose docstring says it is not a transaction state; two different meanings behind one name would be worse than the private import. FAR_LIMIT, FAR_BYTES_LIMIT and RegistrySource are already plain data and a dataclass, so they are exported unchanged from heti.anchored.produce. Rejected leaving the private imports and pinning heti tightly instead, because a pin protects one commit and the donation's readers inherit the coupling. Tradeoff: four names, one method and two constants join a surface heti promises to keep, at v0.0.0 where moving them is still free.
        The ephemeral bundle has a dialect seam; only the KERI RFC-9421 dialect ships in v1 = decision:
          id: t6h3vz
          why: >
            The ephemeral sign/verify core is parameterized over "dialect" and "context"; v1 ships only the KERI
            flavor of RFC 9421 (the signature base binds the AID via signify-resource, a timestamp, and
            @method/@path, with a CESR-qualified signature — the convention keria and signify-ts run) in
            an HTTP context. Chose to build one dialect but not foreclose a second (a plain-Ed25519 /
            vanilla-RFC-9421 dialect and a KERI-to-non-KERI bridge) and other contexts (bare files),
            because external parties who know Ed25519 + RFC 9421 but not the KERI flavor should be
            reinterpretable through a KERI lens later, and the Agent-seam pattern shows a pre-shaped seam
            makes the second implementation a swap, not a rewrite. Deferred to post-v1 (tracked in tick).
            Tradeoff: a little indirection in v1 for a bridge nobody uses yet.
          children:

            The ephemeral bundle thin-wraps keripy's ending.py; heti owns only the dialect/context surface = decision:
              id: h4s6tz
              why: >
                The KERI RFC-9421 dialect reuses keripy's keri.end.ending as the reference for the
                convention: signing delegates the whole signature base + signing to ending.siginput,
                and both sides use ending.signature/designature/desiginput for the Signature and
                Signature-Input headers. The one thing ending does NOT offer is a verify-side base
                builder — siginput couples base assembly with signing and a freshly generated
                `created` — so verify rebuilds the base by mirroring siginput's assembly, exactly as
                keria's own Authenticater.verify does. Chose to reuse ending rather than hand-roll the
                base builder because imbu's rule is "reuse, not reinvent, below the intent boundary,"
                and an independent base builder would risk byte-drift from the reference that only
                cross-implementation testing would catch. heti's own code is the ergonomic surface
                above it: EphemeralKey (over Signer), sign_request/verify_request, and the Dialect seam
                (@t6h3vz) that keeps a second dialect a swap. Rejected owning the base builder for
                control, because the control it buys is exactly the divergence-from-reference risk we
                want to avoid. Tradeoff: heti's wire behavior is coupled to ending.py, which covers
                only @method and @path — adding components like @authority later means upstreaming to
                keripy or forking that logic, and the verify base-rebuild must be kept in lockstep with
                siginput.
              children:

                Ephemeral-bundle errors are a typed taxonomy with stable codes, all permanent = decision:
                  id: x2r7mv
                  why: >
                    Every ephemeral-bundle failure surfaces with a stable symbolic code and a
                    complete-sentence, house-voice message, and every one of them is permanent. What
                    shape the code takes is @cohnne's. Chose a coded taxonomy over generic exceptions so
                    consumers branch on the kind of failure without string-matching prose (the
                    error-handling standard's first axis). Chose permanent-for-all because the ephemeral
                    bundle is pure and deterministic — no network, filesystem, or external service — so
                    no failure here is ever fixed by retrying, and signalling transience would be a lie.
                    Rejected surfacing keripy's ValueError/Exception directly, which gives consumers no
                    stable code to branch on at the library boundary. Tradeoff: a class per failure
                    kind to define and keep consistent.
                  children:

                    Errors adopt the Bakobo dotted code grammar, carried by one exception type = decision:
                      id: cohnne
                      why: >
                        Every heti code is <sorter>.<descriptor>[.<sub>...].<disposition> in lower
                        kebab-case. The obvious alternative — a HETI_L0_* constant per failure — names
                        the library and the layer, which dev/standards/error-codes.md forbids (classify
                        by meaning, never by origin), and is not prefix-matchable. The
                        everything-here-is-permanent finding survives as the trailing `.f` on
                        every one of them — a fact a prefix matcher can see, where a `permanent` boolean
                        was invisible to one. Leaves are abbreviated where unambiguous in the domain
                        (`sig`, `comp`, `alg`, `trans-aid`); the closed descriptor set stays spelled out
                        because it is shared across repos.
                        The class-per-failure taxonomy collapses into ONE HetiError carrying a registry
                        entry, because callers now branch by matching the code (exact, `e.input.` prefix,
                        or `e.*.r` glob). Mirroring sixteen leaves in a class tree would need an
                        intermediate base for every grouping and still could not express a pattern that
                        cuts across descriptors. Rejected keeping the classes as a thin layer over the
                        codes: two classification axes to keep in sync, and the code is the one that
                        travels. Tradeoff: `except MissingSignature` breaks — free at v0.0.0, where the
                        polished public surface is still gated on a first external consumer (@r5w4np).
                        Precision is preserved and increased, not collapsed: each condition keeps its own
                        leaf, and two conflations split — a signature that does not verify (e.proof.f) is
                        no longer the same error as a signed component the request never carried
                        (e.input.missing.covered-comp.f), and a malformed inline keyid
                        (e.input.format.key.f) is no longer the same error as a caller-supplied key of the
                        wrong shape. That last one LEAVES the taxonomy and raises ValueError: it is a
                        contract violation by the calling programmer, caught before any request material
                        is read, and it never crosses a wire, so minting a wire-facing code for it would
                        owe a catalog entry no one would ever look up. Rejected keeping it typed for the
                        sake of an "every failure is a typed heti error" invariant; that is deliberately
                        narrowed here to "every failure attributable to the request."
                        Tradeoff: `except HetiError` no longer catches misuse of heti's own API.
                        The ErrorCode/HetiError machinery lives in heti.errors as a local stand-in for the
                        shared bakobo.errors package error-codes.md names but which does not exist yet,
                        shaped with nothing heti-specific so lifting it later is a file move plus an import
                        change. Consequence: the ephemeral import boundary (@r5w4np) gains one narrow
                        allowance — heti.ephemeral may import heti.errors — which the shared package will
                        satisfy trivially once it exists, being third-party. Rejected putting the
                        machinery under heti.ephemeral, which would make the anchored bundle reach
                        through the ephemeral one to get at it.
                        Registry entries are module-scope literals with a static title, a static detail
                        template with named placeholders, positional args, and a hint; args are
                        length-capped before interpolation, so untrusted header values cannot be echoed
                        unbounded into a message that may be logged.
                      children:

                        The stand-in is collected — heti imports bakobo/errors = decision:
                          id: k53atn
                          why: >
                            @cohnne shaped heti.errors with nothing heti-specific so that lifting it
                            would be "a file move plus an import change," and predicted the shared
                            package would satisfy the ephemeral import allowance trivially by being
                            third-party. Both held. another repo became the second consumer and vendored the
                            module verbatim rather than depend on heti, which is a seam it mocks; that
                            made two copies of one standard in the org, and bakobo/errors is where they
                            converge. This is collecting a debt @cohnne booked, not correcting it.
                            heti.errors stays as the import site, now re-exporting, so no raise site and
                            no registry moves. HetiError is GONE rather than aliased: there is one
                            exception class for all of Bakobo, because callers are supposed to branch on
                            the code and never on the class, and a subclass would invite exactly the
                            branching the taxonomy exists to replace. An alias was written first and
                            rejected — it is a second name for a class that does not exist, so it keeps
                            teaching a model the code no longer has, and `except HetiError` silently
                            catching another repo's error in a process holding both is a surprise the name
                            itself creates. Names carry the model, and this one stopped carrying it the
                            moment the machinery moved. Tradeoff: `except HetiError` breaks for anyone
                            who wrote it — one caller today, witness's contract test, fixed alongside —
                            and that is cheap at v0.0.0, where the polished public surface is still
                            gated on a first external consumer (@r5w4np), and gets steadily dearer.
                            Second tradeoff: heti gains a dependency it must bump to use a new first
                            descriptor, which is friction the closed set is supposed to have.

                KERI-dialect verify refuses a signature that does not cover method, path, resource and timestamp = decision:
                  nid: 6he8xqk8
                  why: >
                    Panel finding SEC-F2 (2026-09-15, tick 77le): verify rebuilt the signature base from
                    whatever covered-component list the wire supplied and checked exactly that, so a
                    signature over trivial components, or the empty list, verified, and could be
                    replayed to any method and path unless the caller read the surfaced covered tuple,
                    which no caller does. Both the ephemeral dialect and the anchored verify_request
                    rebuild through one function (@wklziv), so the floor is enforced there once and
                    binds both: the covered set must include @method, @path, signify-resource and
                    signify-timestamp, and a signature missing any of them is refused as
                    e.rule.coverage.f, the code the vanilla dialect already maps fiki's
                    InsufficientCoverage to, because it is a policy refusal of a signature that may
                    verify, not a forgery. Signing refuses a fields list below the same floor
                    (e.rule.coverage.sign.f), so heti cannot emit a request its own verifier rejects.
                    Chose exactly these four because they are the KERI dialect's whole reachable
                    binding: keripy's ending handles only @method and @path among derived components
                    (@h4s6tz), and signify-ts, keria, heti's ephemeral sign, OwnFacet.sign_request and
                    the test baseline all cover these four, so the floor refuses no known interop
                    signer. signify-resource is in the floor because the anchored path chooses whose KEL
                    to replay from it, and a key shared by two AIDs would otherwise let one signature be
                    attributed to either; signify-timestamp is in because any caller-side freshness
                    check reads that header, and it must be a signed value to mean anything. Rejected a
                    caller-tunable minimum: the dialect cannot cover @query, @authority or the body, so
                    there is nothing to tighten to beyond a header the caller can already see in
                    covered, and an opt-out below the floor is the hole itself. FRESHNESS IS
                    DELIBERATELY NOT ADDED: @p3w5kq keeps verification free of a clock and makes
                    freshness the anchored volatile tier, and bakobo/fiki@67shl6c5 recorded that heti's
                    vanilla dialect passes max_age=None as heti's standing position, so reversing it
                    here would be a cross-repo decision taken inside a hygiene fix. The covered
                    timestamp is what makes a caller's own window enforceable. Tradeoff: cross-path and
                    cross-method replay is closed, but replay of the identical request within the
                    caller's window, and swaps of query, host and body, remain open as @2krzh3ww and
                    ~6ge4 already record.

            The ephemeral dialect seam is realized as a Dialect protocol plus a second verify-only dialect = decision:
              id: s4v6kd
              why: >
                The dialect seam @t6h3vz reserved is now real: a Dialect protocol (the shared verify
                capability) with two implementations — the KERI flavor (@h4s6tz, thin-wrapping keripy's
                ending) and a vanilla RFC-9421 flavor (VanillaRfc9421Dialect). The vanilla dialect is
                verify-only — seam-proving, with no concrete non-KERI producer yet (@r5w4np) — and,
                unlike the KERI dialect, OWNS its RFC-9421 signature-base builder and header codec,
                because keripy's ending encodes the KERI/CESR flavor (self-quoting @signature-params, a
                CESR qb64 Signature) which is not standards-vanilla, so there is nothing to wrap. Chose
                to prove the seam with the smallest REAL second dialect, verified against RFC 9421's own
                Appendix B ed25519 vector rather than a self-made one, so "a second dialect is a swap,
                not a rewrite" is demonstrated, not asserted. Rejected making vanilla sign too (YAGNI,
                no producer consumer) and wrapping ending for vanilla (wrong flavor). Tradeoff: heti now
                owns and must test a second, standards-conformant base builder; the taxonomy also gains
                e.input.missing.key.f, e.input.format.key.f, and e.feature.unsupported.alg.f (@x2r7mv, @cohnne).
              children:

                The KERI-lens bridge recovers the verkey inline or from an authoritative caller key = decision:
                  id: c3m5wp
                  why: >
                    The bridge that lets a non-KERI Ed25519 party be seen through a KERI lens recovers
                    the verifying key two pure ways: inline — the keyid carries the raw Ed25519 public
                    key (base64url, the JWK 'x' / RFC 8037 form), which heti renders as a
                    non-transferable AID (Verfer(raw, Ed25519N)) and returns as a pseudonymous identity
                    (the hwk "pseudonymous inline keys" pattern from draft-hardt-httpbis-signature-key);
                    or caller-supplied — an expected key passed in, authoritative when present (the
                    preregistration case). Chose these two because both are pure and deterministic and
                    so fit the ephemeral no-I/O rule (@x2r7mv), whereas the dominant real-world pattern —
                    keyid = a JWK thumbprint resolved from a JWKS directory (Cloudflare web-bot-auth) — is
                    a network FETCH and therefore belongs outside the ephemeral bundle (watcher-shaped,
                    like @b6n4kq), not in the pure dialect. An inline-key identity is only pseudonymously
                    bound; trust and authority binding is the anchored bundle's job and imbu's — exactly
                    what the ephemeral remit excludes. Rejected baking directory resolution into the
                    ephemeral bundle (breaks the pure, permanent-error invariant) and
                    caller-supplied-only (loses the self-contained pseudonymous case). Tradeoff:
                    inline-key identities are pseudonymous by construction, not attributable on their
                    own.

        Ephemeral verify accepts only non-transferable AIDs; transferable AIDs route to anchored = decision:
          id: p3w5kq
          why: >
            The ephemeral verify path accepts only non-transferable (Ed25519N, "B...") resource AIDs, whose
            verifying key is recoverable from the AID itself (Verfer(qb64=aid)) with no KEL — that
            keyless recovery is the ephemeral floor. A transferable ("D...") AID's current key must be
            established by replaying its KEL, which is anchored; so ephemeral verify rejects it with a typed
            e.feature.unsupported.aid.trans.f error that hands off rather than "verifying now" against
            whatever key the AID string encodes. Chose the explicit rejection over a silent
            best-effort check because the latter would be an ephemeral verification wearing anchored
            clothing — the exact retrograde-defenceless confusion @z5n3rp exists to prevent. Recorded
            here too, as an aside: a request's age is a different question from key-state
            staleness. @j5r4mt governs how old a cached key state may be, not how old a signed
            request may be, so it does not settle replay. How long a signed request may be
            replayed is a policy only the verifying service knows. heti does not decide it for that
            service, and it does not skip the check silently on the service's behalf. The vanilla
            dialect therefore takes `max_age` (seconds, or None to decline) as a required keyword,
            with an optional `now`, and passes both to fiki unchanged, so the caller states its
            replay window the way fiki @67shl6c5 intends (@5gs7jyj9). The KERI dialect still checks
            no request age, because the Signify-Timestamp it covers is self-asserted (keria treats
            it the same way) and keripy's ending offers no window to pass. That is a limitation of
            that dialect, not a position. Tradeoff: callers holding transferable AIDs get an
            explicit anchored handoff, not an ephemeral convenience path.

        A party is what it can do, not where its secrets live = decision:
          nid: 86gf883t
          why: >
            A PARTY IS AN ACTOR THAT CONTROLS A TRANSFERABLE AID WHOSE KEL IT CAN EXTEND.
            Capability, stated directly, and in the plural: a party controls MANY such AIDs, one
            per facet (@3v6pr7st), so "the party's AID" is always wrong. That is what produce
            needs, what anchored evidence requires, and what the glossary already says heti's
            halves are — "a produce half that needs a transferable AID of its own and a consume
            half that needs none".
            THREE TIERS, of which party is the top: an OBSERVER creates nothing and needs no AID;
            an UNANCHORED ACTOR holds a naked non-transferable key, possibly long-lived and even
            reputationed, and creates only ephemeral evidence; a party can extend a KEL.
            "Ephemeral" is always evidentiary here — testable only in the present moment — and
            never a statement about lifespan.
            REJECTED DEFINING A PARTY BY ITS STORAGE, which is what this tree did first and which
            was wrong twice over. Accountability does not require anchoring: a bare key can sign
            an assent and its holder can be held to it, so making the accountability line and the
            storage line the same line only worked by narrowing "accountability" to the strong
            sense — a stipulation dressed as a hypothesis, and one no experience could ever
            refute. And a store is private storage rather than an interface or a capability:
            controlling one strongly predicts being able to complete a ceremony, the way carrying
            a wallet predicts being able to pay, but nobody hands the cashier their wallet.
            Rejected keeping accountability as the line for a second reason too — it would put
            imbu's vocabulary inside heti and cut against @3pszqp's refusal of a policy seam. A
            party exists as a heti object before imbu gives it a charter, and that ordering is
            what the refusal protects.
            NAMING. heti's storage construct is a LOCKBOX, minted in the glossary 2026-08-12,
            never a "wallet". The word carries at least four incompatible senses — KERI's own
            literature uses it for the edge controller application (spec-body.md:17, :61),
            cryptocurrency for key custody plus a balance, Apple/Google for a container of cards,
            and keripy for a one-method view over a credential Reger that holds no keys at all —
            so a reader cannot tell which is meant. keripy's name for the passcode-protected store
            is a KEYSTORE.
            Tradeoff: the definition is a capability test rather than a thing you can point at,
            so "is this a party" is answered by asking what it can do rather than by looking in
            one place. The lesson worth carrying from how this was got wrong: a node marked
            TENTATIVE with a stated falsifier reads as rigorous while being unfalsifiable, and
            the tell was available from the start — the falsifier quantified over experience
            when the claim was about a definition.
          children:

            A party is many facets; a facet is one AID = decision:
              nid: 3v6pr7st
              why: >
                The structure a party's plurality implies. A model in which a party equals one AID
                is not merely incomplete; it is the correlation handle facets exist to deny, so the
                arity is load-bearing rather than a detail of counting.
                THE PARTY IS THE WHOLE, A FACET IS ONE FACE OF IT. Identity is sameness, running
                along two axes: across time, which a counterparty is meant to see, and across
                FACETS, which only the owner is meant to see (papers/if.md). Each facet needs its
                own anchor, because "a single identifier worn across facets would be exactly the
                correlation handle that isolation exists to deny". Facets are minted by
                RELATIONSHIPS rather than chosen for privacy, and they accrete at the scale of a
                password manager — every entry there is one — so heti must expect hundreds per
                party, not a handful. So: a LOCKBOX holds one party's material, a PARTY is the
                actor, and a FACET is one transferable AID with its own KEL, its own keys and the
                credentials that have affinity for it.
                THREE CONSEQUENCES, each a constraint rather than a preference.
                ISOLATION IS AN INVARIANT ON THE PRODUCE API. Sameness across facets is meant to
                be perceptible to the owner and to nobody else, and revealing that two facets are
                one party is the owner's call, one relationship at a time — "never a default,
                never an inference a stranger is meant to draw, never a leak the software condones
                behind her back". heti must therefore never share key material across facets,
                never let one facet's evidence carry another's identifier, and never expose an
                enumeration of a party's facets to anything but the owner. Note this cuts against
                a witness set as a party-wide default: a shared witness pool is a correlation
                handle a counterparty can see, so it is a per-facet choice the owner makes, which
                is the same answer @0wrjurj0 reached from the accountability side and is now
                doubly required.
                WHICH FACET SIGNS IS THE CAPACITY THE ACT IS PERFORMED IN, and capacity is "the
                answer to a question with money attached: when this goes wrong, who pays?" A
                signature made in a representative capacity binds the represented company and not
                the signer, and some acts are genuinely valid in more than one capacity. So facet
                selection is legally load-bearing and heti must not default it, guess it, or
                silently reuse the last one. Where the choice is ambiguous the caller resolves it;
                heti's job is to make it explicit rather than convenient.
                AN ALIAS IS A NICKNAME, NEVER A KEY. It is local, non-unique, changeable, and
                "must never be parsed for meaning by anyone but its creator" (papers/oia.md). A
                first sketch used it as a lookup key, which quietly assumes uniqueness heti cannot
                offer. An alias may be a search hint over a party's own facets; it is never an
                identity, never a wire value, and never parsed. Rejected making it unique within a
                lockbox to buy the lookup, which would be heti redefining somebody else's term to
                suit an API.
                Tradeoff: the produce surface is two levels deep rather than one, every signing
                call must name a facet, and heti now carries a privacy invariant no test of
                cryptographic correctness will catch — an accidental correlation leak passes every
                signature check.
              children:

                A holder presents from a set of copies, each copy belonging to at most one context = decision:
                  nid: 6ffesq9d
                  why: >-
                    Approved by Daniel Hardman 2026-10-20 (Q-SPBC), with changes to the proposal of 2026-10-16 (why-acdc G7, tick 7tsz). THE GAP. Bulk issuance gives a holder several copies of one credential, each issued to its own holder AID, so that two verifiers shown different copies share no identifier to join on (paper section 4). Which copy answers which verifier is the whole of that property, and until now it was chosen only outside heti, in two incompatible ways: keripy's worked example (tests/acdc/test_bulk_issuance.py:810, _copy_index_for) fixes one copy per verifier, and heti-wallet (@43nxfelu there, demo-only) spends each copy once. A caller picking a facet and calling grant can show one copy to two verifiers, and nothing stops it. THE MODEL IS A CONTEXT, not a policy enum. Lockbox.present(copies=, schema=, recipient=, context=None, ...) presents from the copy that belongs to the context, binding a fresh copy to it on first contact. Omitted, the context is the recipient's AID, so by default a verifier sees the same copy every time it is presented to: a verifier recognising that Alice has returned to it is usually fine, and the harm is a verifier seeing her present to other verifiers. context=ONE_TIME uses a never-used copy and binds it to nothing, so it is never shown again, for a presentation even one verifier must not link to another. context="<label>" is sticky to a caller's label, which covers verifiers that are not one-to-one with AIDs: one company running many AIDs, a verifier that rotates to a new AID, an offline engagement key. THE INVARIANT IS HETI'S, never the caller's: a copy belongs to at most one context, ever. When a new context finds no fresh copy, present refuses by a named error and never falls back to reusing one; getting more copies is an issuance the holder repeats. Rejected a boolean, which cannot say that several verifier AIDs are one party or that one party has a new AID; rejected a caller-implemented chooser, which hands the caller the invariant (one can be added later without breaking callers). Neither choice hides what the disclosed claims themselves correlate; that is disclosure's job. WHO NAMES THE COPIES. The caller passes the candidate facets in copies=; heti does not search the lockbox for facets holding the schema, because which facets form a copy set is the owner's knowledge (a management copy issued to a primary AID must never be offered) and @3v6pr7st forbids heti from guessing which facet acts. The binding check, though, spans the whole lockbox, so a copy bound to one context is refused to every other whatever list it appears in. A context whose bound copy is not among the candidates refuses rather than binding a second copy. A context owns one copy across schemas, because the holder AID is the correlator: a copy that holds several credentials (an identity and an age, as keripy's example issues them under one holder AID) presents each to the context it belongs to, and a context whose copy holds nothing of the schema asked for refuses rather than being given a second holder AID. THE RECORD. When a copy is first bound to a context, and for every ONE_TIME presentation, heti anchors a digest seal of the grant's SAID in the copy's KEL before the grant bytes are returned, so a delivery that fails after leaving still counts, and the claim lives with the copy's witnesses rather than only in a store a restore can roll back. Returning to a bound context writes no event and needs no network, so re-presenting to it works offline. The context-to-copy map stays in the lockbox, private to the owner; it is never put in the KEL, where a seal over a context could be tested by anyone who reads the KEL and guesses verifiers. A copy whose KEL shows a claim but which the lockbox has no binding for (an older backup restored, a crash between the seal and the binding, a ONE_TIME use) is unusable for every context and is never reassigned. A claim is an interaction event anchoring a digest-only seal; heti's direct issuance anchors the same shape, so a copy that ever issued directly reads as claimed, which fails closed. OwnFacet.grant stays unrestricted and unrecorded as the manual tool; a first contact made offline stays on that path until it is designed. A context returning to a copy whose claim never reached its witnesses (the anchor wrote the seal and then timed out) drives the claim home before any grant leaves, so no copy is shown on a claim only the lockbox has seen. THE RECORD IS ONLY AS STRONG AS THE WITNESS SET: restoring an older backup rolls back both the binding and the local KEL, and for a copy with witnesses the re-claim it then attempts sits at a sequence number its witnesses already receipted for the original claim, so it is expected never to settle and no grant leaves (reasoned from KERI first-seen, not yet tested against live witnesses); a copy with no witnesses has no record outside the lockbox, and an older backup restored can show it again (Codex on this change). Tradeoff: the first presentation to each context waits on one witnessed interaction event; copies run out under ONE_TIME, and under the default only as new verifiers appear; and a verifier resolving the copy's KEL sees that it was claimed, which tells it nothing it did not cause.
                  children:
                    A claim holds a copy only if it is the first claim the copy's key history anchors = decision:
                      nid: 7ev5mwcf
                      why: >-
                        Tick 3xgs, found by codex's hostile pass on heti#67 and reproduced there. present judges a copy fresh under lockbox._presenting, with no await inside, but the claim's anchor is awaited outside that lock, as it must be, since anchoring waits on witnesses. Meanwhile any other act that anchors a digest-only seal in the same copy's KEL (a direct issuance, or another claim a second lockbox made with the same keys) makes the copy one present's own rule calls claimed, and present still returned bound=True with the grant, so two contexts could hold the same copy, which is the correlation @6ffesq9d exists to prevent. DECISION: once the claim's seal lands, present requires it to be the first digest-only seal the copy's KEL anchors. If another came first, present returns no grant, binds no context, and refuses with COPY_CLAIM_RACED (e.state.conflict.copy-claim.r): retryable, because the next attempt chooses another fresh copy. The copy stays claimed by whichever seal came first, and the losing seal is inert, since a copy is spent once any digest seal marks it. REJECTED holding _presenting across the anchor: it would serialize every presentation in the lockbox behind witness round-trips, and would still not exclude an act that anchors without taking that lock. REJECTED re-checking freshness before the anchor: the window is the anchor itself, so a check before it closes nothing.
                The produce surface is a Lockbox over a Facet base with two specializations = decision:
                  nid: 9ezdh7cn
                  why: >
                    The public shape @3v6pr7st's model implies, settled with Daniel 2026-08-12 and
                    replacing docs/anchored-api.md §2.4's one-AID Party sketch.
                    THREE TYPES. A LOCKBOX is the store — created or opened with a passcode, closed
                    explicitly, holding one party's material and owning the environment (@3qsuwul8).
                    A FACET is the base, carrying what is true of any AID one knows about: the aid,
                    the alias, the OOBIs, its key state and its KEL. OWNFACET adds what only a
                    key-holder can do — sign, rotate, anchor — and OTHERFACET adds what only
                    applies to somebody else's — a refresh, and a `confirmed` flag. Chose a base
                    with two specializations over one type with a `mine` flag because a method that
                    exists and always raises is a runtime surprise a type could have prevented, and
                    because the two sides genuinely add different members rather than merely
                    subtracting.
                    A FACET IS AN ADDRESS-BOOK ENTRY, and the book holds both kinds. That is what
                    makes the base worth having: minting one's own facet and resolving somebody
                    else's produce the same kind of thing, and the consume half's gather begins at
                    an OtherFacet's OOBI.
                    HETI STORES NO ALIAS AND NO CONTACT BOOK OF ITS OWN. keripy already pairs alias
                    to prefix for one's own AIDs in HabitatRecord (hid, name) with habByName and
                    habByPre, and already keeps an address book for others in Organizer over
                    db.cons. So `alias` is a property over keripy's storage. Aliases are not
                    enforced unique — they are local nicknames and uniqueness is not theirs to
                    promise — but they are unique within one book nearly always, so lookup by an
                    ambiguous alias RAISES rather than choosing: an unenforced convention is not a
                    licence to pick silently between two contacts.
                    `confirmed` LIVES ON OTHERFACET ONLY. An alias for a remote party asserts
                    something about who is behind an identifier, and the gap between proved and
                    guessed is where a man in the middle lives (papers/oia.md); COIA flags the
                    doubt with a leading `0` until a human clears it over a trusted channel. heti
                    must not render a guess with the confidence of a proof. The question never
                    arises for one's own facet, which is why the flag is not on the base.
                    VOCABULARY. `aid` is heti's public word, per the glossary; keripy's `pre` and
                    `prefix` stay internal. `mint` is the verb for creating a facet rather than
                    `incept`, because inception is the KERI event while minting is what a
                    relationship does to a facet, and the surface is named for the party's world
                    rather than for the protocol's.
                    Tradeoff: heti's produce surface is wider than keripy's habbing in shape while
                    strictly narrower in power, so a caller who knows keripy will look for verbs
                    that are not there; and reading alias and contact data through keripy's stores
                    means heti inherits their schema and must track it.

    One OSS library, peer to keripy, with the ephemeral-signature subpackage carved off = decision:
      id: m4x7rc
      why: >
        One repository, one OSS library peer to keripy, with the ephemeral-signature subpackage
        carved off and enforced as a CODE boundary (an import test), split into separate
        distributions only if lifecycles diverge. Chose a code-boundary guarantee over a
        separate-distribution guarantee because keripy is a single package, so even a pure consumer
        transitively installs it and a second distribution buys no smaller dependency tree today — only
        ceremony. Rejected folding heti into imbu (open-loop requires the verify path be OSS-inspectable,
        imbu@kp5l4o) and a prove-package/verify-package split (an IPEX verifier is itself a party).
        Tradeoff: revisit the distribution split when a real consumer's footprint demands it.
      children:

        The bundles are named ephemeral and anchored, never L0/L1/L2 = decision:
          id: vyv56d
          why: >
            The glossary — the single source of truth for Bakobo vocabulary — forbids the L0/L1/L2
            numbering outright, and the boundary @m4x7rc drew is untouched by the renaming: heti offers "two feature
            bundles, distinguished by the kind of evidence each deals in — degrees of sophistication for
            participating in the ecosystem, not layers," and directs "name the bundles, never L0/L1/L2,"
            because the numbering collides with executive/faculty/worker and with core/record/workspace
            and smuggles in a layering metaphor that misdescribes all three. So the packages are
            heti.ephemeral and heti.anchored with tests mirroring them, the halves of the anchored bundle
            are PRODUCE and CONSUME (retiring "verify half" from @k7t2mq and @r5w4np), and the numbering
            leaves the code, the docs, and this tree. Chose the bare adjectives over the full lemmas
            (heti.ephemeral_evidence) because the adjectives are the distinguishing words themselves, so
            the axis survives at every import site without spelling the elided noun; rejected a
            heti.evidence parent package, which would name an axis heti is entirely about and so carry no
            information. Choreographies stay unnamed in code until the glossary's open question — whether
            IPEX and the PAP responder belong to heti or to imbu — is closed, so @n3q7vx's "L2" was a
            placeholder and does not become a package.
            The import boundary @m4x7rc enforces is unchanged, and stays ONE-WAY: heti.ephemeral may
            import nothing else inside heti (bar heti.errors, @cohnne), while heti.anchored may reuse it.
            Chose to keep that asymmetry rather than assert mutual independence, even though the naming
            no longer describes a stack, because anchored evidence is produced with the same keys and the
            same RFC-9421 dialect machinery, so forbidding the reuse would buy a tidier claim at the
            price of duplicated code. Rejected pairing the rename with a relaxed boundary: the boundary
            is a dependency fact that @r5w4np's keystore-free posture depends on, and the numbering was
            only ever an ill-chosen way of saying it.
            Cheap now and expensive later: v0.0.0 has no external consumer and the polished public
            surface is still gated on the first one (@r5w4np) — the same argument @cohnne used for
            breaking `except MissingSignature`. Error codes need no change, already being layer-free by
            @cohnne's construction. Tradeoff: one large mechanical diff across code, tests, README,
            docs/design.md, and this tree's own prose, all landing at once.

        The vanilla RFC-9421 wire is extracted to bakobo/fiki, vanilla dialect only = decision:
          nid: 3qewrm0p
          why: >-
            @m4x7rc chose a code boundary over a separate distribution because "even a pure consumer transitively installs keripy and a second distribution buys no smaller dependency tree today," and named its own falsifier: revisit when a real consumer's footprint demands it. That consumer has arrived. merti's controller signs API calls with a non-transferable AID, and the ESB clients and cron jobs behind it need to prove who they are without keripy's 24 direct dependencies (lmdb, pysodium, falcon, hio among them). So the vanilla wire moves to bakobo/fiki, a polyglot repo (py/, go/, js/) over ONE top-level vectors/ set, because a repo per language would fork the vectors that @0pn495tv makes load-bearing. fiki carries the VANILLA RFC-9421 dialect ONLY: heti's KERI dialect stays here, thin-wrapping keripy's ending, so @h4s6tz's refusal to diverge from the reference survives untouched and a port becomes "your language's RFC 9421 library plus a 40-line AID codec" rather than a bug-compatible reimplementation of an unwritten convention. Measured 2026-09-03, sharpening @s4v6kd's "self-quoting @signature-params, a CESR qb64 Signature": the KERI signature base deviates from RFC 9421 three ways at once -- the quote falls after the parameters rather than after the name, component identifiers inside the parens are bare and unquoted, and parameter values are unquoted -- while the Signature-Input HEADER keripy emits is conformant RFC 8941, because http_sfv serializes it. So an off-the-shelf verifier parses the header cleanly, computes a different base, and reports a bad signature: the failure that reads as a key problem for a day. The Signature header differs by DESIGN rather than accident, a KERI Signage carrying indexed/signer/ordinal/digest that RFC 9421's dictionary cannot express, but none of that metadata is covered by the signature and the single-signer non-transferable case needs none of it. The two dialects therefore protect exactly the same facts and there is no security rationale to preserve in the deviation. Rejected the name simple-client-authn: the server side verifies with it too, "authn" claims sessions and tokens fiki will never do, and the name has to survive being suffixed as fiki-go and fiki-js. Rejected carrying BOTH dialects in fiki, which would make heti.ephemeral a full pass-through -- a bigger prize, bought with the drift risk @h4s6tz exists to refuse. Tradeoff: heti.ephemeral becomes only a PARTIAL pass-through; vanilla SIGNING does not exist anywhere today (@s4v6kd made vanilla verify-only on YAGNI grounds) so the client's core path is new code rather than moved code; and EphemeralKey stays doubled, because heti's KERI sign path hands a keripy Signer straight to ending.siginput, so fiki gets its own key type over the same 32-byte seed and the same AID string, cross-tested in heti for byte-identical output.
          children:
            fiki's default covered set closes the query, host and body gaps = decision:
              nid: 2krzh3ww
              why: >-
                heti's DEFAULT_FIELDS covers Signify-Resource, @method, @path and Signify-Timestamp, which leaves the request body, the query string and the host entirely unprotected. RFC 9421 splits @path from @query, so a signed GET /things?limit=1 is indistinguishable from ?limit=1000000, and a POST body can be swapped wholesale. That ceiling is structural for the KERI dialect and @h4s6tz already books it as the standing tradeoff -- ending.py handles only @method and @path, so adding @authority means upstreaming to keripy or forking that logic. fiki is not under that ceiling, so it does not inherit the hole: it defaults to @method, @authority, @path, @query and created, plus RFC-9530 Content-Digest whenever there is a body, and REFUSES to sign a request that carries a body with no Content-Digest. Chose refusal over a warning because a signing-side warning is read by nobody and a verifier has no way to discover after the fact that the body was never covered -- fail closed, the org principle. Chose this over parity with the KERI dialect, which would have made the two comparable at the price of shipping a known hole into every language port. Rejected covering @target-uri instead of the @authority/@path/@query trio: it binds the scheme too, which a client behind a TLS-terminating proxy cannot reproduce. Tradeoff: a fiki-signed request is not verifiable by heti's KERI path at all, because the covered sets do not overlap, so the dialect is a deployment-time choice rather than a fallback chain -- which is why merti's server accepting vanilla (settled 2026-09-03) is a precondition for the client story and not an optimization.
            fiki raises its own exceptions; heti maps them to Bakobo error codes = decision:
              nid: 5e5wm8um
              why: >-
                fiki must install without bakobo-errors, because a dependency that travels into every port is a dependency every port has to reimplement, and the whole point of the split is a library a cron job can install. So fiki raises its own exception types and heti maps them at the boundary onto the existing e.input.* and e.proof.* codes, which stay heti's and stay stable -- heti.anchored.errors already re-exports SIG_MISMATCH by importing it, and @cohnne's one-way allowance depends on that not breaking. The mapping is TOTAL and a test proves it rather than a reviewer remembering: every fiki exception type maps to exactly one code, and a fiki exception with no mapping fails heti's suite instead of reaching a caller unclassified. Rejected fiki depending on bakobo-errors, which would keep one taxonomy across the boundary but export Bakobo's error philosophy, its sorter/descriptor/disposition grammar and its house voice into Go and JS, where none of it is wanted. Rejected heti catching a fiki base exception and raising one generic code, which would collapse a taxonomy @x2r7mv built deliberately. Tradeoff: two vocabularies for the same failures, and the plain-sentence titles the error-handling standard requires live only on heti's side, so a direct fiki consumer gets a worse message than a heti consumer does -- accepted because a foreign-language consumer would not have read English house-voice prose out of a Python package anyway.
            fiki's oracles are RFC 9421's own vectors plus one committed Bakobo vector set = decision:
              nid: 0pn495tv
              why: >-
                The vanilla dialect never used keripy as its reference -- @s4v6kd already has it owning its own base builder and pinned to RFC 9421's own Appendix B.2.6 Ed25519 vector -- so extracting it creates no drift risk that did not already exist, and the KERI dialect that DOES wrap ending is not moving. What is new is N language ports that must agree with each other. Two oracles carry that. First, RFC 9421's Appendix B vectors, which every port runs and which no Bakobo party authored, so conformance is checkable against something we cannot quietly redefine. Second, a committed vectors/ set at the fiki repo root for the part the RFC cannot cover: the AID lens (a 32-byte Ed25519 key rendered as a B-prefix non-transferable AID and back), the default covered set @2krzh3ww, and the refuse-a-body-without-Content-Digest rule. One polyglot repo rather than a repo per language exists precisely so those vectors cannot fork. Rejected generating the Bakobo vectors FROM keripy, which would reintroduce the dependency the split removes and pin fiki to a reference that is not the standard; the AID codec is instead cross-checked against keripy inside HETI's suite, where keripy is present anyway, and byte-equality there is what keeps fiki's key type and heti's EphemeralKey interchangeable over one seed. Rejected deferring the vectors until a second language actually appears: they are the only thing that makes a port checkable at all, and a hand-port with no vectors is a fork with a delay on it. Tradeoff: the vectors must be regenerated deliberately when the default covered set changes and nothing gates that, so a port passing stale vectors looks green -- the mitigation is that the vector file carries the covered-set default in it, not that anyone remembers.

            The vanilla dialect delegates to fiki and maps its exceptions onto heti's codes = decision:
              nid: 4n9m4xfz
              why: >-
                heti.ephemeral's vanilla dialect stops owning an RFC-9421 implementation and delegates to bakobo/fiki, which @3qewrm0p carved out of it. VanillaRfc9421Dialect keeps its name, its place in the Dialect seam (@s4v6kd) and its EphemeralVerdict return, and becomes a translation layer: it hands fiki the request, and maps fiki's exception classes onto the codes @x2r7mv already defines. The mapping is TOTAL and tests/ephemeral/test_vanilla.py proves it by walking FikiError.__subclasses__(), so a class added in fiki fails heti's suite rather than reaching a caller unclassified (fiki @8zw78n0v). Chose delegation over keeping heti's own base builder in sync with fiki's, because two implementations of one wire format is exactly the drift @h4s6tz refused to accept against keripy and there is no reason to accept it against fiki. THE MEASURED REASON THIS IS NOT COSMETIC: on 2026-09-04, before this change, heti could not verify a fiki-signed request at all. fiki's DEFAULT_COVERED includes @query and VanillaRfc9421Dialect._DERIVED did not, so heti refused with e.feature.unsupported.comp.f before it ever checked a signature; content-digest recomputation it did not do at all. A Bakobo service verifying with heti would have rejected its own fiki clients. Chose to widen heti's verify signature ADDITIVELY -- a `body` keyword, and a `path` that may now carry a query string -- rather than changing it to take a URL, because the Dialect protocol's shape is (method, path, headers) and the anchored bundle's verify_request mirrors it deliberately (@wklziv); fiki takes the authority from the Host header when the URL is relative, so no URL needs synthesizing and no scheme needs guessing. Chose to keep the KERI dialect entirely alone: it still thin-wraps keripy's ending (@h4s6tz), still covers only @method and @path, and the gap that leaves is the subject of WebOfTrust/keripy#1669 rather than something heti closes locally. Rejected making fiki an optional extra, which would mean heti shipping two code paths for one dialect and testing the one nobody runs. Tradeoff: heti gains a dependency on a Bakobo library that is itself young and whose API @3qewrm0p says is not yet stable, so heti pins it by commit for the same reason it pins keripy; and the two dialects now differ in what they do with a query string in `path`, since the vanilla one splits it per RFC 9421 and the KERI one signs it as part of @path.
              children:
                fiki 0.8.0's five new refusals map to five new heti codes = decision:
                  nid: 8cknk6eg
                  why: >-
                    heti moves its fiki pin from 9ccc07f to py/v0.8.0 (e3173da), and fiki added five exception classes in between (fiki tick 7qn2). @4n9m4xfz requires the mapping to stay TOTAL, so each gets a code, classified by the obstacle rather than by which fiki function raises it. DuplicateComponent -> e.input.format.covered-comp.dup.f: a covered list naming one component twice is decidable from the request alone, which is what input means, and it sits beside e.input.missing.covered-comp.f and follows the .dup leaf of e.input.format.witness.dup.f and e.input.format.member.dup.f. InsufficientCoverage -> e.rule.coverage.f: the verifier's stated minimum refuses a signature that may well be valid, which is the reason e.rule.expired.f and e.rule.stale.f sit under rule rather than proof, so a caller matching e.proof. for forgery does not catch it; rejected e.input.missing.*, because nothing the request needs is absent, it merely commits to less than this verifier demands. UnknownKey -> e.id.invalid.signer.f: the verifier's own resolver, or its expected keyid, establishes that this signer is not one it accepts, which takes a lookup and so is not input, and is about who is calling, which is id; it follows e.id.invalid.observer.f and e.id.invalid.batch.f, heti's existing 'not signed by the party I expect' codes. UnsupportedSigner -> e.feature.unsupported.aid.multisig.f: a key state with no single key satisfying its threshold is a signer kind fiki's one-signature wire cannot express, beside e.feature.unsupported.aid.trans.f; rejected folding it into e.id.invalid.signer.f, because fiki keeps the two classes apart precisely so that 'I do not know you' and 'I know you and cannot verify your kind' stay distinguishable, and a caller reacts to them differently. Unauthenticated -> e.id.invalid.request.f: an unsigned 401 says the peer did not accept who the request claimed to be, and fiki reports it as an authentication failure rather than a missing signature so that its unsigned body is never read as an answer. FOUR OF THE FIVE ARE UNREACHABLE from VanillaRfc9421Dialect today, which passes fiki no resolver, no minimum, no expected keyid and verifies no responses; only DuplicateComponent can arrive. They get codes anyway, as UncoveredBody and MalformedDigest already did, because @4n9m4xfz's totality test walks fiki's whole class tree and because the day heti passes a minimum or verifies a response is not the day to start naming codes. Tradeoff: four codes in the registry that no heti caller can currently receive, and a code's meaning cannot change once shipped, so these names are committed before any caller has exercised them. Falsifier: if heti ever passes a resolver and finds UnknownKey and UnsupportedSigner need the same reaction from every caller, merge them by deprecating one with a named successor. A SIXTH CODE, e.input.format.header.dup.f, came out of the hostile review of heti#37: fiki 0.8.0 refuses a header map naming one field twice in different case (Host and host) as a ValueError, because to fiki that is its caller's mistake (fiki @235933km). To heti it is the request's. A server that copies a request's header lines into a dict gets both spellings straight off the wire, so the uncoded ValueError would escape heti as a crash rather than a refusal, which is the line @cohnne draws: every failure attributable to the request carries a code. heti therefore checks for the duplicate before calling fiki rather than catching fiki's ValueError, because catching it would also swallow genuine misuse of fiki's API that @cohnne says must stay a ValueError.
                ? heti runs fiki's format-4 vectors from fiki-vectors at its fiki pin, and vanilla verify takes fiki's policy arguments = decision
                : nid: 5gs7jyj9
                  why: >-
                    heti moves its fiki pin from py/v0.8.0 (e3173da) to fiki main at 5976457 (py 0.10.0, vectors_format 4), and installs fiki-vectors from the same commit as a dev dependency (fiki @58dr3z98). The vendored tests/vectors/fiki copy, its DIGESTS and the drift alarm are deleted. The alarm compared heti's copy with the working tree of a sibling fiki checkout, so it failed whenever fiki moved ahead of heti's pin and never when heti's adapter disagreed with the fiki it runs. A package built from the pinned commit cannot drift from that commit, so the alarm has nothing left to watch. The rule is that heti never disagrees with fiki (Daniel, 2026-10-16): every case in accepts.json and refusals.json runs, with no exclusion list, and a failing case is fixed in heti or first in fiki. Each case's url is handed to heti as `path` unchanged, because `path` has always been passed to fiki as the request-target, and fiki now reads either form: origin-form takes its authority from Host, absolute-form from the URL. This makes the earlier test-side split into path and Host unnecessary, and with it the three limitations it produced. The two leading-zero port cases now pass, because an absolute-form target carries its scheme, so the default-port rule applies without heti guessing one (@4n9m4xfz, tick 36tj). A caller that knows the scheme it served on states it the same way, by passing the absolute-form target. The ip-literal case passes because fiki closed tick 465p in vectors_format 3 and pins the Host variant too (heti tick 5ekg). The fiki 0.10.0 API change is breaking, and VanillaRfc9421Dialect.verify takes it the way fiki intends. `max_age` (seconds, or None to decline) and `authorities` (the @authority values this verifier serves, or None to decline) are required keywords with no default. A default for either would make the decision for the caller, which is the silent skip fiki @67shl6c5 and @524c8qgv removed. `now` and `minimum` are optional and pass to fiki unchanged, with fiki's own default minimum when `minimum` is omitted. A case's expected_aid becomes heti's expected_key by fiki.verifying_key. The one exception is expected-aid-is-empty, which fiki refuses as MalformedKey: heti's spelling of an empty AID is an empty key, and heti refuses that as a ValueError before the request is read, because to heti it is the caller's mistake (@cohnne). The test asserts this rather than skipping it. Two other fiki call sites change with the pin. The observer's batch endpoint passes authorities=None, because it verifies against its own configured callback URL rather than a received Host, so the authority is bound by construction and a batch signed for another service fails the signature. The watcher client passes expected_keyid=None, stated rather than omitted: expected_aid already binds the signer's key to the pinned watcher AID, and bakobo/watcher signs with fiki's default keyid, the raw key, so requiring the AID's spelling (fiki profile R1) would refuse every real watcher until the watcher names its AID as keyid. Rejected: a heti-side exclusion list, which the rule forbids. Rejected: defaulting max_age or authorities to None inside heti, which would keep the old signature at the cost of the decision fiki requires. Rejected: a new `scheme` keyword for tick 36tj, because the absolute-form target already carries the scheme. Tradeoff: every caller of vanilla verify must now pass max_age and authorities. heti has no in-tree production caller of it, so the cost falls on the guide and the tests. Falsifier: if a fiki vector can only be satisfied by heti reading something fiki does not, the verbatim mapping is wrong and needs a translation step of its own.
    heti verifies; it does not validate, and holds no policy seam = decision:
      id: 3pszqp
      why: >
        heti stops at evidentiary integrity. VALIDATION — verification plus business logic, such as
        whether an issuer is one we accept — is a different verb with a different owner, and heti will not
        carry it, not even as a seam applying a caller-supplied predicate. Chose the clean refusal over
        defining the protocol while shipping no policies with it, because a policy seam inside heti is
        exactly where imbu's authority layer would begin leaking down, which this tree's root goal
        forbids; the glossary already draws the line as two separate evaluations, heti verifying
        genuineness and imbu's policy engine evaluating constraint satisfaction. Rejected, for now, the
        argument that consumers will each re-derive "verify, then check the issuer" and that such
        duplication is what @q4m7tk exists to prevent: the duplication is a few lines of composition per
        call site, whereas an authority boundary once breached is not recoverable, and no consumer has yet
        asked. THAT is the falsifier — if the stewards, and cesrview independently grow the same
        non-trivial composition, the seam earns its place and this decision should be revisited. Note the
        error standard already reserves e.party.* for "another actor's conduct or choice", giving "we
        don't accept this issuer" as its own example, so a consumer composing validation has a code space
        to raise from without heti minting anything. Tradeoff: every consumer writes its own compose step,
        and heti's surface stays narrower than the job most callers actually have.

    heti depends on the Bakobo keripy fork, pinned to a commit = decision:
      id: v7k2np
      why: >
        heti builds on keripy rather than reimplementing KERI/CESR primitives, and depends on the
        Bakobo fork (github.com/bakobo/keripy) over upstream WebOfTrust/keripy so Bakobo controls when
        upstream instability is absorbed and can carry fork-only changes its stack needs. Pinned to an
        explicit commit (a uv git dependency at a fixed SHA), not a tracked branch, so CI is
        reproducible build-to-build and a keripy change can never silently shift heti's behavior
        between runs — SHA bumps are deliberate, reviewed events. Rejected an editable/path install
        (unbuildable in CI) and a PyPI release (the fork isn't published to an index). Tradeoff:
        staying current with keripy is a manual SHA bump rather than automatic, and a pinned commit
        can lag fixes in the fork until someone bumps it.
      children:

        heti requires Python >=3.14, inherited from keripy = decision:
          id: f3k7wq
          why: >
            heti's requires-python is >=3.14, matching the floor keripy (@v7k2np) sets at the pinned
            commit (keri 2.0.0.dev6 declares Requires-Python >=3.14). Chose to inherit keripy's floor
            rather than pin heti to an older interpreter, because heti's interop with keripy is
            in-process (@d5r7mk) — the two share one runtime, so heti cannot support a Python keripy
            won't run on. Rejected loosening the bound with environment markers or vendoring, which
            would claim support heti can't actually deliver. Tradeoff: consumers must be on 3.14+, a
            very recent interpreter, which narrows adoption until it is widespread.

        heti pins the SEDI substrate, which merges upstream rather than cherry-picking from it = decision:
          nid: 32yncev5
          why: >-
            The pin moves from 698cc439 (feat/decls-on-keyalg, @39j9vrt2) to bcfaa7c4 on bakobo/keripy's sedi-substrate branch. That commit is 698cc439 merged with upstream WebOfTrust/keripy main at ec307cd7 (which carries #1643, the node-only IPEX grant @2ezf0mns ports to) and with WebOfTrust/keripy#1576's head e85a924f (pre-created-registry bulk issuance), then a reconciliation of regeventing.py as the union of the fork's verifier side (upd, vetRegistries, Rever) and upstream's issuer-side _RegEventer and issuer binding, then the edge-verify work (keri.acdc.chaining and keri.acdc.edging) that @7x58x34w's far-node walk calls, then the bakobo/hio pin restored: upstream's setup.py swapped it for hio 0.7.20 from PyPI, which lacks ioflo/hio#162's temp-root cleanup, and heti's two pool-cleanup tests failed on it until the pin came back. heti cannot land @7x58x34w on any older pin, because edging.py exists nowhere else. REVERSES @39j9vrt2's REASON FOR CHERRY-PICKING. That node took the declaration commits by cherry-pick because the branch they landed on carried 125 commits of upstream churn through coring, counting and structing, and heti's golden fixtures pin bytes that churn could move. Measured on this substrate, the worry did not materialise: after @2ezf0mns's port the full suite passes at 100% branch coverage, and the regenerated demo transcript differs only by the list brackets @2ezf0mns put around a.o. So merging upstream is now the cheaper way to stay current, and heti takes it. WHAT heti INHERITS BY IT: #1643's grant framing (@2ezf0mns, which gives up stock admit of a heti grant), and a stricter vetRegistries that now refuses an ACDC whose issuer is not the AID that incepted the committing registry; heti's suite passed unchanged under that, so nothing here relied on the looser rule. Rejected pinning edge-verify's own tip (c70e70f1), which sits on the unreconciled trial merge where regeventing lacked upstream's _RegEventer and 51 keripy tests failed, and whose commits were reworded before anything was pushed, so it is on no branch GitHub serves. Rejected waiting for upstream to merge #1576, whose timeline is not Bakobo's. Tradeoff: the pin names a commit on a demo branch rather than on the fork's main, so that branch must never be rewritten or deleted until the commit is reachable from main, or GitHub may stop serving it; and imbu, which reaches keripy only through heti, must re-pin after heti does.
          children:

            heti re-pins to sedi-substrate-v3 (keripy 80f77b73), and the ward's Core is Sam's = decision:
              nid: 4xtrpk5s
              why: >-
                Daniel approved (Q-CFPQ, 2026-10-02) a second re-pin, to WebOfTrust/keripy main 80f77b73 (#1705), and named it the pin the Summit freezes at on 2026-10-16. The pin moves to 6f95d314 on bakobo/keripy's new sedi-substrate-v3 branch, which is sedi-substrate-v2 merged with 80f77b73; v2 is left as it was. Upstream changed only Sam's test module, and of his schemas only Core, which gains an optional guardians edge group: an m-ary operator over up to four guardian edges, first to fourth. That replaces Bakobo's separate Ward Core variant (schema this.i @hxqwde3o), so the ward bindings heti checks (@7fmmstlv) move with it. A Core's guardians members must each reach a guardianship whose disclosed ward is the Core's issuee, and a Ward AuthZ's authority must be one of the guardianships its subject Core's guardians group names; both keep their existing refusal codes. Sam's schema leaves the group optional and its operator, and each member's far schema and operator, as free strings (Codex on schema#16), so heti holds a Core's guardians group, when present, to an operator of AND or OR and each member to the guardianship schema and NI2I, and refuses otherwise with a named code before any edge is judged; a member naming the Residence schema, say, would otherwise count as guardianship evidence. Every member edge of the group is held to schema identity like every other reviewed SEDI edge (@2zf2zue9), which now walks into the group. The old Ward Core profile is no longer a reviewed pin, so a credential claiming it refuses as an unsupported SEDI profile rather than verifying under rules no longer maintained. heti also mints edge groups now: a block with no far node of its own whose members are edges (or groups) has every member nonced and SAIDed through the fork's Compactor, so a Core's guardians group can be issued, not only verified (@3fp05p2f's division of labour, one level down). Tradeoff: legacy Ward Cores issued under the 9a8b7aa7 profile stop verifying in heti; nothing outside the demo ever issued one.
            A reviewed SEDI profile's edges must reach credentials issued under the schemas they pin = decision:
              nid: 2zf2zue9
              why: >-
                The fork's edge verifier treats an edge's s as a constraint: it validates the far node's fields against each pin, inherits a group's pins into its members, and never compares the far node's own s, so a credential issued under a lookalike schema whose shape satisfies the pin passes (Codex on heti#28, which found it through Sam Smith's permissive Age: a lookalike Age could back an age-portrait's over21 claim while skipping @3njsju7c's Age checks, which key on the far node's own s). REVERSES this node's first draft, a general rule that every walked edge's far node name exactly the pinned SAID: under the fork's constraint semantics a pin may legitimately be a stricter schema than the far node's own, and inherited group pins can name several schemas at once, so a general equality rule is wrong in principle and would have needed its own walker beside the fork's. Instead heti applies equality only where the SEDI schemas heti has reviewed mean identity, which is every edge they declare: Sam's Core utahAgent, Residence and Age coreIdentity, the county and age-portrait presentations' source edges, the guardian's citizen, authorization and constraints edges, Ward Core's utahAgent and guardian edges, and Ward AuthZ's authority and subject edges (Codex found the authorization and Ward Core utahAgent edges missing from a first list). For a node issued under one of those schemas, each such edge that is expanded, pins a SAID string and reaches a presented far node must reach a credential whose own s is that SAID, or the graph is refused by the existing EDGE_UNSATISFIED code once the fork has judged the operators, so a pin naming a schema heti does not hold keeps its own named refusal. This subsumes @3njsju7c's walked-Core check. Not addressed here and pre-existing: an I2I presentation edge constrains the far node's issuee, not its issuer, so whether an Age or Core came from the State is the verifying application's policy; heti's verdict names the walked nodes for that purpose. The fork-side gap is worth proposing upstream.
            Schema pins judge parsed far-node fields in the substrate = decision:
              id: wtpejdie
              why: >-
                Move the two tested keripy edge-verifier commits onto sedi-substrate and pin
                their resulting tip, so both SAID-named and inline schema pins judge a CBOR or
                MGPK far node's parsed fields. Schemer reads JSON, while a far credential may
                arrive in any supported kind; handing it raw bytes falsely refuses an honest
                pinned edge. Rejected retaining heti's _Fields wrapper because it fixes only
                SAID-named pins and duplicates the format conversion at one call site. The
                fork's edging.pinned owns both pin forms, so the correction belongs there.
                The new pin also makes this one behavior reproducible for heti's verifier.

            heti re-pins to sedi-substrate-v2, which merges WebOfTrust/keripy main 9a8b7aa7 = decision:
              nid: 9jr6c2s9
              why: >-
                Daniel decided on 2026-10-01 (Q-S1J9) to re-pin the Summit demo to Sam Smith's current keripy main before the 2026-10-16 schema freeze, so the demo stays checkable against his vectors. The pin moves from 429edc9a to 32c21466 on bakobo/keripy's sedi-substrate-v2 branch: sedi-substrate (429edc9a) merged with upstream main at 9a8b7aa7, which brings #1693 (multiply-endorsed IPEX grants and presentation-registry authentication), #1694 (oneOf SAID-or-block on Core), #1695 (SEDI over IPEX), #1696 (Age, Organizational Unit and Issuing Agent), #1697 and #1700 (AID Replacement and Core's primary field). regeventing.py is again the union of the fork's verifier core and upstream's vetBinds, as under this node's parent. Measured before any heti change: the full suite passed unchanged at the new pin, so nothing in heti's wire or verification paths depended on what upstream changed. What did move is Sam's test module, so the vectors heti reproduces for the plan's M2a falsifier (his IAR, Core, Residence, and now his Age) are re-derived from his salts and stamps at 9a8b7aa7, and the SEDI schema fixtures follow bakobo/schema's re-pin (schema this.i @3x2jtfxc). His Core now names a real far node, Sue's Issuing Agent credential, instead of a placeholder digest, and its required primary flag and nameSuffix block are part of the bytes heti must reproduce. Tradeoff, as before: the pin names a commit on a demo branch, which must not be rewritten or deleted while anything pins it.
              children:

                The verifier holds Sam's Age to the bindings his schema leaves open = decision:
                  nid: 3njsju7c
                  why: >-
                    Bakobo's own sedi-age pinned its identity edge's far schema to Core, its operator to E1E, and its message type to acg, so schema validation alone refused an Age that named some other credential or none. Sam Smith's Age at 9a8b7aa7, which replaces it, types coreIdentity.s as any string, coreIdentity.o as any non-empty list, and t as optional, so the same Age bytes with a coreIdentity edge pointing at an unrelated credential under NI2I alone, or carried as an acm, validate and verify (Codex on heti#28). Kept Sam's bytes, because byte identity with his module is the point of the re-pin, and put the binding in the verifier, as heti already does for the ward graph (@7fmmstlv) and the presentation claims: any credential naming Sam's Age schema, root or far node, must be an acg whose edge section is expanded and whose coreIdentity edge names Sam's Core schema with E1E among its operators and nothing beyond E1E and NI2I (an inverting NOT would turn a revoked Core into a valid edge), and when the Core is walked it must itself name Sam's Core schema, because the fork validates a far node's shape against the edge's s without comparing the far node's own s; otherwise it is refused by a named, permanent code before any edge is judged. E1E itself is then the fork's to enforce once the Core is presented. Rejected accepting a compacted edge section, which would leave the binding uncheckable and therefore unchecked; a holder discloses Age's edges, which carry nothing private. Rejected amending Sam's schema again, which is what @3x2jtfxc unwound.

            heti re-pins to sedi-substrate-v4 (keripy 927c0cb8), and a guardianship is Sam's = decision:
              nid: 9js7t84x
              why: >-
                Daniel approved (Q-NQYB, 2026-10-13) a third re-pin, to WebOfTrust/keripy main 927c0cb8 (#1714), the last planned before the Summit's 2026-10-16 freeze; a late upstream change reopens it only by Daniel's decision. keri moves to bakobo/keripy sedi-substrate-v4, v3 merged with upstream; v3 stays what the 80f77b73 pins ran on. Sam's Core, Residence and Age change SAID, and he now publishes his own Guardian schema: issuee is the guardian, a.ward is the ward's AID as a plain string, a.role names the relationship (his vectors: parent), with issued and expiration dates and a utahAgent edge. heti's reviewed guardian profile becomes his, so the ward check reads a.ward as a string, and the ward-action evidence carries the guardianship's role in place of the scope and powers Bakobo's guardian 3.0.0 carried; what a role may do is the verifier's policy, as before. The evidence also hands back the guardianship's issuedDate and expirationDate values, and refuses a guardianship that withholds either; heti compares neither with a clock, because whether an act falls inside them is judged at the act's own time, which @5lt7thzh keeps archived acts standing on (hostile pass on #43). Bakobo's guardian 3.0.0 is retired, so a credential claiming it refuses rather than verifying unchecked. Sam's new DI1I and I1I operators are not implemented: no spec defines them and the demo's leaves do not carry them, so an edge naming one stays an unknown operator and refuses. The heti pin carries gap-agenda G15 (and G18/G14 if merged), accepted by Daniel 2026-10-13 (Q-V7D5).
            heti re-pins to v4 after bakobo/keripy#7 (ec5aa121), which merges 327 upstream commits = decision:
              nid: 7l4vz4t7
              why: >-
                Daniel asked for the port on 2026-12-16, splitting it from a stopgap that bumped four advisory-flagged dependencies on the old line. The pin moves to bakobo/keripy ec5aa121, v4 after #7 merged WebOfTrust/keripy main at 2140b937 (#1826), 327 upstream commits. lmdb goes to 3.0.0, hio to bakobo/hio 5a7f006 (0.7.24 plus body limits), and the fork now pins msgpack, multidict, semver and setuptools past their advisories itself, so heti's four lock-only overrides for them go. FOUR UPSTREAM CHANGES REACH heti, each measured against the suite rather than inferred from its error. (1) ipexing.admit now refuses unless keripy's own IpexHandler accepted the grant into db.exns and its AuxiliaryHandler vetted the disclosed registry; a stock handler refuses every heti grant (I11), so heti builds its admit from the builder's parts instead (@2m3mrq04). (2) Flow-opening IPEX messages are now xip, not exn (upstream 3409ce35), so heti's grant intake reads both ilks and lets the route decide, which keeps a stock apply or offer refused as a deferred negotiation verb rather than as malformed. heti's own grant stays an exn: making it a xip would move every grant SAID again, which @9su7b26h prices as a wire decision of its own, and nothing yet needs it. (3) keri.acdc.scheming requires a semver version on every schema, and keripy's registry and IPEX grant handler now validate a credential against its schema themselves. The example schema docs/examples/schemas/membership.json gains version 1.0.0, so its SAID moves, and docs/why-heti.md drops its claim that keripy's handler takes in a grant of a schema-breaking credential, which no longer holds (measured: the handler refuses it), along with the keripy column's own Schemer.verify call, now redundant. (4) keripy's statedict.get now reads through to the database (#1763), so heti's readthrough helper, which existed only because .get missed remote key state after a restart (imbu ad3b07c), is deleted and every caller uses .get. Iteration still sees memory alone, so the produce-half guard against iterating kevers stays. DI2I's climb now imports keri.core.eventing.delegationRefusal, which keri.acdc.relating only re-exports. Rejected keeping heti's readthrough helper as belt and braces: a second path to the same answer is a second thing to keep in step, and the restart regressions it was written for still run against .get. Tradeoff: heti still pins a commit on a fork branch rather than upstream, and the five keripatch replacements stay, because each one's guard test still says keripy needs it.
    heti's public API is async; hio is an internal, boundary-confined driver = decision:
      id: y3f6nk
      why: >
        heti's public surface is asyncio-shaped: every I/O-bearing call (verify, and the produce/party
        operations that fetch from witnesses) is `async def`. keripy's concurrency substrate is hio
        (@v7k2np) — a cooperative, single-Doist, single-thread generator scheduler where Kevery event
        verification is synchronous pure-compute and only witness I/O is Doer-based, and where LMDB/Hab
        access is not thread-safe. heti bridges hio to asyncio internally and confines it: no hio type
        (Doer/DoDoer/Doist/tymth, or a live Hab) ever crosses heti's public boundary — the surface
        trades only bytes/dicts/dataclasses plus async — enforced structurally like the verify/keystore
        import boundary (@r5w4np, @m4x7rc). Chose an async public shape because it is the single
        irreversible commitment and the right direction: a synchronous core wraps trivially in async,
        whereas a sync public API forces every caller to block and cannot be made async later without
        breaking them; keripy also proves a witness fetch can be driven to completion synchronously
        (Doist.do([QueryDoer], limit)), so what crosses the boundary is plain data, not a coroutine over
        hio. Chose the no-hio-leak rule because it is what keeps the internal driver a two-way door:
        behind the facade heti may run a single-process async-wrapped Doist now and later switch to hio
        0.7's Boss/Crew multiprocessing (process-sharded Doists, LMDB-safe across processes) for
        fleet-scale reflexive verification, or drop hio entirely should keripy gain a native async path,
        with no consumer change. Rejected exposing hio-native Doers (leaks keripy's unusual cooperative
        model into every consumer and forecloses the swap) and a synchronous public API (forfeits
        fleet-scale I/O concurrency and is the bad one-way door). Process-sharding and free-threaded
        (no-GIL 3.14t) multi-Doist are deferred future work the facade preserves without designing for
        now (YAGNI) — the current build is GIL-enabled 3.14 and keripy/LMDB are not free-thread-safe.
        Tradeoff: heti owns and must maintain the hio↔asyncio bridge — the first in the KERI ecosystem,
        where keria instead serves HTTP via Falcon/WSGI over hio's own server — plus a structural test
        guarding the boundary.
      children:

        Every public entry is thread-safe; whatever holds state serializes itself = decision:
          id: vpttan
          why: >
            heti had no concurrency contract at all, and the gap surfaced the moment a session wanted
            to hold a keripy database across calls. MEASURED rather than reasoned, 2026-08-06: 24
            threads each replaying into their OWN scratch environment produce correct key state every
            time, while 24 threads sharing ONE environment return STALE sequence numbers and raise
            nothing — sn 0 where the evidence establishes sn 1 — because Kevery.kevers IS db.kevers
            (keripy src/keri/core/eventing.py:4220-4225), so sharing a database shares the in-memory
            key-state map and one thread reads what another is still filling.
            That failure SHAPE decides it. Silently stale key state is a signature verifying under a
            since-rotated key, which is the precise hazard the anchored bundle exists to prevent
            (@z5n3rp), arriving through heti's own concurrency rather than through an attacker; and it
            fails OPEN, which the org's fail-closed principle forbids outright.
            So every public entry heti offers is safe to call from any thread. The pure functions share
            nothing, each replay taking its own scratch environment (@wklziv), and any object holding
            state serializes its own critical section: the Verifier session takes a threading lock
            around the replay, never across an await, so the synchronous verification block is atomic
            with respect to other threads while the event loop is never held.
            Chose the lock over three alternatives. Rejected documenting single-thread affinity, as a
            database connection does — the cheapest option, and it makes correctness depend on a caller
            reading a docstring where the penalty for not reading it is a wrong verdict rather than a
            crash. Rejected thread-local environments, correct but multiplying the very cache @j5r4mt
            exists to amortize by the thread count, so caching degrades exactly as concurrency rises.
            Rejected dropping the session environment and paying a fresh one per call, which IS correct
            by construction and costs only about 3ms, but forfeits cross-call caching altogether, which
            is the reason the session exists.
            Cost, stated rather than buried: a Verifier serializes verification, so throughput within
            one session does not scale with threads. That is the right trade at roughly 5ms a replay,
            and threads were never the scaling story — @y3f6nk already reserves process-sharding (hio
            Boss/Crew) for fleet scale, which is what a GIL-enabled build and keripy's
            non-free-thread-safe LMDB actually permit. A caller wanting parallelism today uses more
            sessions or more processes, and both are correct.
            Tradeoff: one more invariant to keep — a lock that must never span an await — and a session
            whose throughput is bounded by one replay at a time.

    heti's watcher port takes materials and a threshold, never an answer = decision:
      id: b6n4kq
      why: >
        heti's watcher port takes MATERIALS (events, witness receipts, TEL proofs), and the verify
        path takes a configurable watcher SET with a threshold rather than a single source. Chose
        materials-in because a verdict crossing into a caller that cannot replay it makes the watcher
        a trusted oracle and rebuilds the closed loop open-loop rejects (imbu@kp5l4o) — you then
        trust it only for completeness/liveness ("did you hide a rotation or duplicity?"). Where
        exactly that line falls is @oiuds2's, and it is a boundary rather than a verdict.
        NOTE WHAT THIS DOES NOT CLAIM, because an earlier wording of this node ("a shared watcher
        returns evidence, not verdicts") was an absolute, was superseded by its own child @oiuds2 on
        2026-08-05, and went on being read as live doctrine by a sibling repo for another week. It
        constrains what HETI CONSUMES; it says nothing about what a watcher may offer. A shared
        watcher MAY return verdicts, and what bounds the risk is the trust boundary a verdict
        crosses rather than the verbosity of the answer (@oiuds2, bakobo/watcher@23idgj). heti's own
        reason for replaying regardless is @lg5q7y's, and it is a choice about heti, not a limit on
        watchers. Chose
        poolable-with-threshold because a watcher is, by KERI's definition, the VERIFIER'S own chosen
        monitor, so consulting several is not a phone-home. Tradeoff: heti re-runs cheap local crypto
        over the returned materials rather than accepting a ready-made answer, and forgoes whatever a
        verdict would have saved it on an edge it fully trusts.
      children:

        v1 ships an in-process watcher only, behind the interface = decision:
          id: w3r5nk
          why: >
            v1 ships only an in-process watcher behind the watcher interface; the remote shared-watcher
            service is deferred to phase 2. Chose interface-first / one-impl because the shared service
            only amortizes across OVERLAPPING identifier sets (the org case) and heti can operate without
            it at first, mirroring imbu's InProcessAgent to RemoteAgent seam so the remote impl is a later
            constructor swap, not a rewrite. Tradeoff: no cross-party key-state amortization in v1.

        v1 fetches key state from a witness's unauthenticated HTTP endpoint = decision:
          id: pskhoz
          why: >
            The watcher port needed an implementation, and the obvious route — keripy's own
            querying layer — turns out to be keystore-bound: Hab.query() creates, SIGNS and returns
            a qry message, and QueryDoer takes (hby, hab), so fetching that way would have given the
            keystore-free consume half (@r5w4np) a keystore. That looked like a collision needing
            @r5w4np relaxed. It is not, because the two paths are siblings rather than layers.
            keripy's witness HTTP server exposes GET /query?typ=kel&pre=<AID> on a bare falcon app
            with NO middleware and NO authenticator (src/keri/app/indirecting.py:1191), returning
            clonePreIter bytes as application/cesr. Nothing on that path inspects the requester.
            The signed qry is a different thing wearing a similar name: a KERI EVENT, routed through
            the mailbox and reply machinery where BADA needs an authenticated author to decide
            whether a reply supersedes an earlier one. Its signature is protocol routing, not access
            control. And gating reads would protect nothing anyway — a KEL is self-authenticating
            public data, carrying the controller's signatures and the witnesses' receipts, so
            whoever receives it can verify it and there is no secret in it to withhold. That is the
            design, not an oversight in it.
            Chose the HTTP endpoint over three alternatives. Rejected giving the watcher a throwaway
            non-transferable AID to sign queries with, which works and needs no keystore but buys a
            reinterpretation of @r5w4np in exchange for nothing the endpoint does not already give.
            Rejected driving keripy's querying layer with a real Hab, which forfeits the posture
            outright. Rejected waiting for a remote watcher service (@w3r5nk), which is phase 2 and
            would leave v1 unable to fetch at all.
            Three consequences, one of them large. @r5w4np holds as LITERALLY WRITTEN rather than as
            reinterpreted — no keystore, no AID, no party code. The bytes are already exactly right,
            since clonePreIter is the same call heti.testing builds its fixtures from and the shape
            Evidence wants, receipts attached. And THE HIO BRIDGE IS NOT NEEDED FOR v1: plain HTTP is
            asyncio natively, so @2hsp3m's "the bridge is needed only for the fetching convenience
            path" is superseded — even that path does not need it. @y3f6nk's rule stands untouched
            and its structural test still guards the boundary; there is simply nothing behind the
            facade to bridge yet, which makes the two-way door cheaper to keep open, not harder.
            NAMING, which the shape forced: one watcher answers with one segment, so the
            source-to-bytes binding survives (@4ixjgb). A component that queried several witnesses
            and merged them would destroy exactly that. So the implementation is a WitnessWatcher,
            a client for ONE witness, and the in-process posture is a SET of them that gather pools
            — which is @oiuds2's point stated in code: a watcher is a posture toward evidence, not
            necessarily a component in a deployment. That retires "InProcessWatcher" as a name.
            Tradeoff: this route is keripy's witness server, and another implementation may not
            expose it, so heti depends on a convention rather than on a specification. That is what
            the port is for — the endpoint is one transport behind it, and a deployment whose
            witnesses speak something else supplies a different Watcher. heti also gains an HTTP
            client dependency it did not have.
          children:

            A watcher asks the OOBI route, and falls back to the query route = decision:
              nid: 9ffgeyjj
              why: >
                @pskhoz picked /query?typ=kel because it is unauthenticated and serves clonePreIter
                bytes. Both still true, and one thing it did not weigh: the SAME witness server also
                mounts /oobi/<cid>/<role>/<eid>, equally unauthenticated, and the two disagree about
                delegation. QueryEnd serves clonePreIter, which for a delegated AID omits the
                delegator chain and therefore establishes nothing at all. OOBIEnd serves hab.replay,
                which begins with a recursive db.cloneDelegation and hands over the whole chain
                root-first. So the consume half could verify a delegated AID from evidence a caller
                supplied (@8zy2zrh3) while being structurally unable to FETCH one — a capability
                gap that was a wrong endpoint rather than a missing feature.
                THE FALLBACK IS NOT BELT AND BRACES. Measured 2026-08-14: OOBIEnd additionally
                refuses — 404, no body — when the AID's latest event is not yet fully witnessed,
                where /query serves it happily. A controller mid-publication is an ordinary,
                transient, entirely lawful state, and making it ungatherable would trade a
                delegation capability for a liveness regression on every identifier. So a watcher
                asks the OOBI route and, on 404, asks the query route. One source, one segment, two
                attempts to get it — never two segments, which would break the source-to-bytes
                binding @4ixjgb and @pskhoz both turn on.
                WHAT THE FALLBACK CANNOT DO IS HIDDEN FROM NOBODY. Query-route bytes carry no chain,
                so for a delegated AID they establish nothing — and that failure is already legible,
                because @8zy2zrh3 made it name the missing delegator. Rejected suppressing the
                fallback for delegated AIDs, which cannot be decided before fetching: whether an AID
                is delegated is a fact in the KEL heti is trying to obtain. This is also what makes
                tick 5t5x worth contributing upstream rather than merely noting — once QueryEnd
                serves hab.replay, the fallback stops being lossy and this node's second half
                becomes redundant.
                AND THE REPLAY STOPS FAULTING ON WHAT A SERVER ACTUALLY SERVES. An OOBI response
                carries signed loc-scheme and end-role replies alongside the key events, and heti's
                Kevery was built with no Revery, so every one of them raised a ValidationError into
                the fault sink. Measured harmless today only by accident: the faults carry the
                WITNESS's prefix, so _rejected — which maps ValidationError to
                e.proof.event.sig.f — does not match on the subject. It would match the moment a
                server that is not one of the subject's witnesses answered, because then the
                end-role replies carry the SUBJECT's prefix, and a healthy stream would be reported
                as a controller signature that does not verify. So the replay registers reply routes
                and consumes them. Key state is still derived from key events and from nothing else:
                heti reads kevers and has never read the key-state-notice store, so a notice remains
                what @lg5q7y says it is — a doorbell, not an answer. Rejected filtering replies out
                of the stream before parsing, which would mean heti reframing CESR it did not write
                and would put a second parse where @nh3txp refused to have one.
                Tradeoff: the ordinary fetch is one request in the good case and two when a witness
                has nothing fully witnessed to serve, and heti now depends on a second keripy route
                convention rather than one.

        Deference is bounded by the boundary a verdict crosses, not by verdict-vs-evidence = decision:
          id: oiuds2
          why: >
            A watcher that returns a boolean does not always rebuild the closed loop, and where the
            line actually falls is at a boundary rather than at a verdict. The conclusion a stricter
            reading reached — a poolable watcher set with a threshold — survives intact, and so does
            everything it was protecting. Two things decide it. First, a WATCHER IS A
            POSTURE toward KERI evidence, not necessarily a component in a deployment plan: the
            recommended default is the local-resolver pattern, where a watcher is "as simple as an
            in-process component in a verifier's own software stack that queries multiple witnesses
            directly before reporting any result" (keri-bible bible/02-security-model-and-threat-posture.md:145,
            citing wtbo.md §5) — which is what keripy already does when asked for an AID's key state, and
            what heti will drive and perhaps have to harden. So heti relies on a watcher the moment it
            asks keripy for key state, and no trust boundary is crossed at all. Second, verdict-vs-evidence
            is not itself the trust mechanism. The invariant that IS doctrine is narrower and sharper: no
            verification path may acquire a TRUST dependency on an external service, because witnesses and
            their kin are "sources of data, never sources of authority" (00-lens claim 1, ibid.:30).
            What replaces the absolute is a gradient of deployments ordered by the boundary a verdict
            crosses — same process (keripy's own multi-witness fetch: no boundary at all), same pod, same
            k8s cluster, an intranet DMZ under one ops team, and a global internet watcher any client may
            call. Deference is unremarkable wherever co-opting the watcher implies the attacker already
            holds admin over its clients, which covers everything up to the single-ops-domain case; it is
            a genuine centralization risk only at the far end, and that end is not hypothetical — the
            corpus grants the "super watcher" as the one case where additional trust assumptions really
            mean trust centralization, with GLEIF's as the live instance (ibid.:178; cr-ad-trust.md §5).
            Chose the gradient over the absolute because the absolute imports an invulnerability objective
            KERI does not adopt: its objective function is mission survivability — continue functioning
            under attack, make hostile acts observable and attributable, preserve evidence for recovery —
            not the prevention of whole attack classes (keri-bible/keri-doctrine.md:29). Rejected keeping
            "evidence, never verdicts" as a rule, because it forbids the one case that is pure waste
            (asking a co-located component to re-verify what it just verified — bakobo/watcher@23idgj)
            while doing nothing about the case that actually bites, which is silence.
            Consequence for the interface: what a watcher can get wrong is two things, not one, and they
            are not symmetric. COMMISSION — a verdict that is false — is caught by replaying it locally
            against the materials behind it: cheap, deterministic, and needing nothing beyond that one
            response, so heti's watcher port must be able to demand materials ALONGSIDE a verdict or a
            spot-check costs a second round trip. OMISSION — silence about a rotation, revocation, or
            duplicity the watcher has already seen — is invisible to replay, because the materials handed
            over are consistent with the verdict given; it is detectable only by comparing independent
            sources, which is why the port takes a SET and why bakobo/watcher@bv2wr4 puts per-item
            provenance, first-seen ordinal, and timestamp on the wire (a watcher whose tip trails its
            peers is the tell). Recorded here too: bakobo/watcher is a SIBLING keripy consumer, not a heti
            embedder (watcher@vdw662) — it optimizes for bulk standing verification where heti verifies
            one-offs — so the glossary line calling heti "embedded by watchers" is owed an amendment.
            Tradeoff: heti now carries a deployment-shaped judgment — which boundary is this verdict
            crossing? — that no code path can settle on its own, so it must surface to the caller (@2hsp3m)
            instead of being fixed in the library.
          children:

            heti embedded in the client is what keeps a shared watcher honest = decision:
              id: 2hsp3m
              why: >
                Because deference is bounded rather than forbidden (@oiuds2), what makes the whole
                gradient safe is that every client embeds heti and can REPLAY what a watcher told it.
                Chose to make replay a first-class operation of the anchored-evidence consume surface —
                take a watcher's answer plus the materials behind it and recompute the verdict locally,
                with no network — rather than a diagnostic bolted on later, because replay is what turns a
                fast cached answer into an accountable one and removes the incentive to lie: a watcher
                that expects to be spot-checked gains nothing by lying, and the risk it does keep
                (staying silent) is met by pooling. This is the posture the corpus says a KERI deployment
                needs and most lack — "treat observer/watcher infrastructure as a first-class security
                control, not an optional add-on" — and the single criticism of KERI that survives
                objective-function realignment is precisely that this layer is optional and immature
                (keri-bible bible/02-security-model-and-threat-posture.md:149, :186).
                heti's own invariant stays absolute even though the watcher's does not: heti never returns
                a verdict it did not compute itself. A watcher supplies materials and never authority,
                and there is no trusted edge on which that softens (@lg5q7y). That is "sources of data, never sources of
                authority" (@oiuds2) applied to heti's output, and it is what open-loop requires
                (imbu@kp5l4o) — a third party re-verifying heti's answer from public bytes is doing
                exactly what heti did, which cannot be true if heti forwarded someone else's judgment.
                Detection this way is lagged, probabilistic, and coverage-dependent by construction,
                never immediate (ibid.:149) — so the sampling rate and the staleness a caller tolerates
                are VISIBLE CALLER INPUTS, never buried defaults, on the same reasoning as @j5r4mt: a
                security-relevant knob that fails open as it drifts stale has to be a decision the caller
                makes on the record. Rejected a fixed internal sampling default (it would silently set the
                detection lag for every consumer) and rejected replaying every verdict (that is simply not
                using the watcher, and forfeits the amortization bakobo/watcher@lpxjwd exists for).
                Consequence, refining @w3r5nk: heti's "in-process watcher" is largely not new heti code —
                keripy already ships the posture as ``keri.app.watching``, whose ``Adjudicator`` compares
                each watcher's reported key state against local state and against its peers
                (``diffState``) under a PER-CALL threshold (``toad``, defaulting to unanimity among
                registered watchers) and reports one of four outcomes: consistent, lagging, update, or
                duplicitous. heti drives that and may need to harden it upstream. keripy also already
                draws the line this decision needs: ``adjudicate()`` is synchronous pure compute over the
                local database, while only FETCHING key state is Doer-based (``querying``/``agenting``),
                the path bakobo/watcher@gdynr2 bypasses. So a materials-in consume API — replay and
                adjudicate over evidence someone else fetched — is hio-free, and the hio-to-asyncio
                bridge @y3f6nk owes is needed only for the fetching convenience path. Tradeoff: two
                entry shapes to keep coherent (bring-your-own-materials and fetch-for-me) instead of one.
                Not reusable as-is, though: ``Adjudicator`` hangs off a ``Hab`` — it reads the watcher
                registrations keyed by the caller's own AID (``db.obvs``) — so the keystore-free consume
                posture (@r5w4np) can reuse the free-standing ``diffState`` but must re-scope adjudication
                around a caller-supplied watcher set rather than a Hab's.
              children:

                heti always verifies; a watcher amortizes fetching, never judgment = decision:
                  id: lg5q7y
                  why: >
                    heti always verifies, and there is no "on a trusted edge, a shortcut" clause and no
                    sampled-replay knob. Two facts kill the shortcut. First, the protocol barely offers
                    it: a key state notice carries no event
                    and no controller signature over one, and its own docstring omits the anchor field
                    because a notice's "main purpose ... is to trigger the download of the latest
                    events." A KSN is a doorbell, not a delivery, so nothing in it can be verified end to
                    end. What a watcher can hand over that IS evidence is
                    the event stream carrying the controller's signatures and the witnesses' receipts —
                    the object @oiuds2's replay actually needs. Second, taking materials and declining to
                    replay them saves almost nothing: the expensive part of KERI verification is the
                    standing background I/O, not the per-event crypto, which is cheap after a cached head
                    (bakobo/watcher@lpxjwd). So the only shortcut worth having is skipping the FETCH, and
                    heti verifies every answer it returns, always. Chose that over a caller-selectable
                    verify/defer mode, which would trade the open-loop property (imbu@kp5l4o) for a saving
                    measured in local hashing. Rejected keeping a defer mode for the in-process edge where
                    deference is provably harmless (@oiuds2): harmless is not useful, and a knob nobody
                    should turn is a liability waiting for the one caller who turns it in the wrong
                    deployment.
                    Consequences, all simplifying. There is ONE anchored-consume result type, carrying a
                    verdict heti computed together with the evidence it computed from — which settles the
                    SHAPE of the open contract question, leaving only how evidence is represented on the
                    wire (raw CESR versus a structured proof set), a representation choice belonging to
                    the API surface rather than an intent fork. The sampling rate @2hsp3m made a caller
                    input is void: replay is not sampled but universal, so commission is caught
                    immediately and completely rather than probabilistically, and the lagged,
                    coverage-dependent detection the corpus warns about applies only to OMISSION, which
                    pooling defends and replay never could. The watcher port is therefore a MATERIALS
                    SOURCE with a threshold, never an answer source, and @oiuds2's gradient stays true of
                    watchers in general while heti simply never exercises its far end.
                    CORRECTED 2026-08-06 (reviews/2026-08-06-anchored-contract, SPC-F7): this node first
                    said a KeyStateRecord is "digests and derived values" and that keripy's cross-check
                    reaches into db.evts rather than into the notice. Both are wrong. A KeyStateRecord
                    carries k, kt, n, nt, b, bt, c and di (keripy src/keri/recording.py:77, :113-131),
                    and Adjudicator.adjudicate takes the WATCHER side from the notice store while only
                    the local side is replayed state, comparing i, s and d alone
                    (src/keri/app/watching.py:101, :108-109, :183-230). The conclusion survives on the
                    other fact — a notice carries no event and no controller signature over one — but the
                    correction cuts against this node's cost argument and is recorded rather than
                    buried: keripy amortizes cross-source divergence detection over small notices where
                    heti demands a full stream from every source in the set. A signed KSN used as a
                    TRIPWIRE that triggers a full fetch defers no judgment, so it stays compatible with
                    this decision and belongs to the watcher port's design, not to this node. Tradeoff: heti pays
                    local replay on every anchored consume, and cannot offer a "just tell me" call even to
                    an operator who would rationally accept one inside a single pod.

    Caching has three freshness tiers keyed to mutability = decision:
      id: j5r4mt
      why: >
        The verification cache is tiered by mutability — immutable (schemas, past key events, keyed by
        SAID; cache forever), slowly-changing (current key state; freshness = the watcher's poll
        cadence), and volatile (TEL revocation; an explicit per-verify recency policy). Chose to make
        revocation freshness a FIRST-CLASS per-verify input rather than a buried default, because the
        volatile tier is the one that silently accepts a revoked credential if it goes stale — so recency
        must be a visible caller decision, not an implicit TTL. Tradeoff: a heavier verify signature
        wherever revocation matters.

    The ACDC slice is v2-first, and the fork tracks upstream main = decision:
      nid: 0nx0p6gd
      why: >
        heti's credential slice speaks ACDC v2 — acm ACDCs, rip/bup/upd registries, IPEX v2 — and
        never mints a v1 wire artifact. Chose v2 over keripy's complete v1 stack on three measured
        facts (2026-08-14). heti's facets already mint KERI v2 KELs: mint passes no version and the
        fork's Habery default is Vrsn_2_0 (keri/app/habbing.py:899), so v1 credentialing would fight
        heti's own habs — Registry.make defaults its version from the hab and raises on a v2 one
        unless Vrsn_1_0 is forced at every call site (upstream-ledger 77mz). The v1 verifier carries
        landmines heti would be wrapping around rather than fixing: Tever.verifyAnchor runs only at
        TEL ingest and the ACDC-attached anchor triple is stored and replayed unverified (upstream-ledger
        55ms), the issuer field is never checked against the registry's controlling AID (6rf2), and
        a revoked credential is saved exactly like a live one (32r7). And wire artifacts persist:
        every v1 credential issued would be migration debt with a governance story, which is the
        same reasoning that keeps @4ixjgb genus-pinning what heti emits. Rejected v1-now-v2-later
        for exactly that reason. The cost, priced with eyes open: no v2 registry verifier exists
        anywhere — upstream's registring.py and siblings are docstring stubs and nothing consumes a
        rip/bup/upd — so Bakobo writes the first (@6sky0f0s), against a spec whose text is still
        settling (editorial defect batch upstream-ledger 3nch; substantive gaps 3b5o, 57ud, 5qcy, 7skf,
        5u4y). Scope, stated so nobody re-litigates it later: until a second implementation can
        verify a v2 registry, heti-issued credentials are intra-ecosystem evidence — imbu relies on
        them because imbu embeds heti — and the boundary fails loud, since a v1 verifier rejects
        the v2 version string. T0 recorded: bakobo/stack merged upstream main at 1108108a (62
        commits, zero textual conflicts, both suites green, spec worked-example vectors
        byte-identical), and the pin follows @v7k2np's discipline. Tradeoff: first-implementer risk
        and an ecosystem of one for now, bought so heti never carries legacy wire debt.
      children:

        Registries are unblinded first, and the blindable package is deferred whole = decision:
          nid: 895yr58n
          why: >
            heti issues upd registries — public state — this tranche; Daniel's call, 2026-08-14.
            The verifier still handles bup, because a registry heti meets in the wild may use
            either or mix them mid-life (spec :1962), so the deferral is production-side only.
            Chose unblinded first for three reasons the panel sharpened. The blinded form is still
            settling: its blind derivation names no KDF, tier, or path encoding (upstream-ledger 3b5o), so
            artifacts blinded today are interoperable only within keripy's lineage. No consumer yet
            needs hidden status — the GCD v2's own shape is undecided (bakobo/schema 25ra) — and
            the spec itself says the unblindable update's advantage is simplicity while foreclosing
            nothing. And the format's privacy properties are not free riders on the event shape:
            observer-decorrelation and knowledge-decay hold only when no-op blind-rotation churn
            runs (:2131, :2135, :2137), which no tranche scheduled, so shipping bup production
            without churn would have been claiming a property the deployment does not deliver
            (review PRV-F1). Deferred WHOLE, on tick 7vhf, because the package's parts are
            load-bearing for each other: the salt is key-grade material (holding it reads the
            registry's entire state history, :2133) and belongs at the lockbox's core tier; the
            custody invariant is scoped to issuer-side salts because the spec's designated-discloser
            model is two-party custody, and an issuer-only reading would steer holder disclosure
            into per-event blind provisioning — a holder-to-issuer usage-correlation channel
            (review PRV-F3). Falsifier: a consumer that demonstrably needs hidden status; then 7vhf
            lands as one piece, starting from the panel's findings instead of rediscovering them.
            Tradeoff: registry state is public meanwhile, and heti makes no correlation-minimization
            claim for it.

          children:
            heti issues blinded state only, one registry per credential, with the salt handed to the issuee sealed = decision:
              nid: 7dcltme4
              why: >-
                Supersedes @895yr58n, decided with Daniel 2026-10-06 and 2026-10-08 (tick 7vhf; Q-KG71, Q-NB06, Q-A4Z1, Q-TMB4). WHY THE PREMISE MOVED: @895yr58n deferred blinded production because the blind derivation was unpinned and no consumer needed hidden status. keripy now pins the derivation (Blinder.blind: a nonce stretched from a salt with the event's sequence number as the path, keri/core/structing.py at bakobo/keripy 6f95d314), and upstream keripy's TEL accepts only rip and bup (regeventing.IssuerIlks; 'upd' is deprecated), so a stock-keripy verifier refuses every chain heti issues today. heti therefore stops issuing upd. Existing upd chains stay verifiable by heti's own verifier. ONE REGISTRY PER CREDENTIAL. keripy's verifier for blinded chains (regeventing.vetBinds) requires a registry's latest non-vacuous update to bind the credential being verified, so a registry carries exactly one credential's state; keripy's worked examples are independent registries (tests/acdc/test_bulk_issuance_*_registry.py). Issuing a credential incepts its own registry (rip) and blinds its issued state (bup), anchored together; revoking blinds the revoked state on that registry; nothing about a registry is chosen by a person any more, so the user-facing 'registry create' and '--registry' go away. A pre-created pool, which hides issuance timing from readers of the issuer's KEL, is tick 6xun and stays separate (Daniel, Q-TMB4). THE SALT. Each credential's registry has its own random salt, from which every blinder on that registry is derived. In the issuer's lockbox it is held encrypted under the keystore's own encrypter, as keripy holds its salts, and no API returns it in plaintext. The spec's designated-discloser model is two-party custody, and @895yr58n refused per-event blind provisioning as a holder-to-issuer usage-correlation channel, so the issuee receives the salt ONCE, sealed to each of its current keys (X25519 sealed box derived from the Ed25519 key, keripy Encrypter), and from then on derives any blinder on its own registry without asking. Per-credential salts are what make that handoff safe: holding one reveals that one credential's state history and nothing else. An issuee key with no X25519 form (P-256) is refused by name. CHURN. Blinded state hides the timing of an issuer's acts only if no-op blinded updates ('churn', keripy's vacate: target and state empty) also run (ACDC spec :2131-2137; keri-bible 05:169 makes uniform timing a privacy requirement). heti runs nothing between calls (@8vhr5458), so churn is a verb the issuing application drives. A verifier therefore needs a disclosure for every blinded update back to the latest non-vacuous one (vetBinds), which the holder derives from its salt. WHAT BLINDING HIDES, stated narrowly: state is hidden from anyone reading the published TEL without the salt or a disclosure. It is not hidden from the verifier-side Observers, which per Q-NB06 receive each event's blinder from the issuer's Registrar so status can be checked without the holder; that feed (an issuer publisher heti does not have today, blinders in the witness Registrar's batches, and the Observer storing them) is the second half of 7vhf and lands separately. Rejected keeping a shared registry with a blinded aggregate: it fits bulk-issued copies of one credential to one holder, not unrelated credentials. Rejected handing the holder each blinder as issued: it cannot cover churn without a call back to the issuer per event, the correlation channel @895yr58n refused. Tradeoff: every issuance pays one more TEL event and one argon2id stretch per blinded event; issuance timing stays visible in the issuer's KEL until the pool of 6xun exists; Registry as a person-chosen container disappears from the API and the TUI.
              children:
                ? the grant carries the disclosures, and the salt sealed at grant time to the issuee of a credential the granter retains as issued = decision
                : nid: 0ky6uwqz
                  why: >-
                    Refines @7dcltme4 on how the salt and the disclosures travel, decided while building it (tick 7vhf, 2026-10-09). THE GRANT CARRIES BOTH. A grant's signed a section gains a.blinders, the disclosures from the latest non-vacuous update forward (exactly what keripy vetBinds needs, so earlier history stays private), derived from the granting facet's salt when it holds one; and, only when the granting facet issued and still retains this exact credential (matched by SAID in its own retention, never by what the bytes say) and the recipient is the credential's issuee, a.sealed: the salt sealed to each of the issuee's CURRENT keys. Sealing happens at grant time rather than at issuance so the keys are current and any grant of the issuer's own credential to its issuee hands the salt over, including a credential whose issue was interrupted and recorded later. The issuee opens a.sealed on admit and keeps the salt, encrypted under its own facet, only if it reproduces every blinded update on the chain; otherwise it neither uses nor keeps it and reads the state from a.blinders. Hostile-input bounds: a.sealed is at most 64 entries, a sealed value that is not a salt opens to nothing, and the disclosures kept are the parsed ones that were verified. WHY IN THE GRANT: the alternative, conveying the salt and disclosures beside the grant, leaves every caller a second artifact to carry and pair correctly, and a holder re-presenting after churn would need fresh disclosures it could only get by conveying them out of band too. Inside the grant they are covered by the sender's signature at no cost, and verification never trusts them beyond what vetBinds checks against the updates that committed to them. INTERRUPTED ISSUE: an issue is marked in flight before it anchors; once its anchor settles, by the retry or by any later act, the next issue, revoke or churn ingests the kept update and records the chain before acting, and an issue that finds one refuses with PRIOR_SETTLED rather than incepting a second registry. Tradeoff: heti's grant gains two fields a stock keripy receiver ignores (heti's grant already differs from stock, @2ezf0mns); a salt sealed to a recipient's keys is readable by anyone who later holds those keys, which is the same exposure as the credential's own disclosure.
                  children:
                    a far node carries its own disclosures, in verify_acdc's far= and in a grant's a.far = decision:
                      nid: 2esspycr
                      why: >-
                        Refines @0ky6uwqz for far nodes, found while building @52nmpc23 (heti-bup, 2026-10-14). Once heti issues nothing but blinded registries, every credential another rests on through an edge has a bup head, and verify_acdc judged a far node's registry with no disclosure at all (verifying._standing through edging.registryStanding, which calls vet with no blinder), so no chained credential heti issues could verify: the Residence that rests on a Core, every SEDI age portrait, every guardianship. A far node therefore carries its disclosures the way the near credential does. far= takes (acdc, tel) or (acdc, tel, blinders), the third bounded and parsed as verify_acdc's own blinders= is, and a far node's standing is judged by the same _vetted the near credential uses, so vetBinds reads its state through any churn back to the latest update that binds it; issued is valid, revoked is invalid, and any other disclosed state is FAR_NODE_INDETERMINATE. A far node presented with no disclosure on a blinded head refuses MISSING_BLINDER, as a near one does. On the wire, a grant's a.far entry gains blinders, the CESR text of that node's disclosures, supplied by the caller or derived from the granting facet's salt when it issued the far credential (@0ky6uwqz's rule, one node along); admit parses it into the triple and AdmitResult.far carries it, so a holder can regrant. Rejected keeping edging.registryStanding and handing it the head's blinder: it calls vet, which reads only the head, so a far node churned once after issuance would state nothing and refuse. Rejected one flat blinders= covering near and far together: which disclosure belongs to which node would be heti's guess, and a disclosure matched to the wrong registry proves nothing. Tradeoff: a.far grows by the disclosures, the same exposure a.blinders already carries for the near node; a stock keripy receiver ignores the field.
                    a grant to an AID this lockbox has never met carries the disclosures and no salt handoff = decision:
                      nid: 24n8tv37
                      why: >-
                        Refines @0ky6uwqz (imbu-async, plan keri-adoption, 2026-10-17). A grant addressed to an AID this lockbox has never met, no facet of its own and no remembered contact, is built like any other: it carries a.blinders, the disclosures the recipient needs to verify and present, and no a.sealed, because there are no current keys to seal the salt to. That is exactly what the grant already does for a remembered contact whose key history this lockbox does not hold (heti 7989713), and the two cases are the same fact, that no current keys are known, so they get the same answer. WHY THIS REVERSES WHAT GRANT DID: the refusal (NO_SUCH_FACET from lockbox.facet(aid=recipient) in ipex._handoff) came from the answer to Copilot on #38 (0625800), which moved the issuee check from issue to grant and refused there whenever the salt could not be sealed. 7989713 then decided the contact-without-keys half of that the other way, granting with disclosures and no handoff; 1646dc3 restored the facet lookup above it with no recorded decision, which left the never-met half refusing for a reason the code below it had already given up. No this.i node ever ruled that a recipient must be known. WHO NEEDS IT: imbu issues to citizens' holder AIDs it has never resolved, and imbu's rule (imbu tick 73xp) is that conveying a credential needs no address-book entry; grant is conveying. Rejected requiring consumers to remember() every recipient before granting: it writes one contact per holder into the issuer's lockbox, a growing correlation record of everyone it ever issued to, and it still produces no handoff, since a transferable AID remembered without its KEL has no keys to seal to. Rejected resolving the recipient's KEL inside grant: grant is a synchronous, offline act over bytes (@8ht325vx), and fetching would make it a network act with a timing signal. Tradeoff: an issuee granted this way holds disclosures for the state at grant time and no salt, so after a later churn or revocation it cannot derive fresh disclosures and must be granted again once its key history is known, or get them from the issuer's Observer feed (tick 7vhf); that is the cost 7989713 already accepted for a contact without keys, now paid by one more case. Fails closed: nothing is sealed to guessed keys, and the disclosures are checked by vetBinds against the updates that committed to them like any others.
                      children:
                        grant refuses a recipient that is not an AID = decision:
                          nid: 7hhr06c9
                          why: >-
                            Refines @24n8tv37, found by the hostile pass on its land (codex, 2026-10-17). Once grant stopped looking the recipient up, nothing on the grant path checks that the recipient is an AID at all: keripy's exchange accepts any string as ri, so a grant addressed to a typo is built, signed and returned as if it could be delivered. So grant refuses a recipient that does not parse back to itself as a keripy Prefixer, as a TypeError like its other caller-mistake checks on recipient and the same comparison registries._demand_aid makes for an issuee, because Prefixer reads only the length its code declares. Rejected a coded BakoboError: the recipient is the calling program's argument, never conveyed input, and grant's existing recipient refusals (not a str, empty) are TypeErrors. Rejected leaving it to the recipient: a grant nobody can receive is only discovered when nobody admits it, which is the silent failure fail-closed exists to prevent. Tradeoff: the body-size bound's recipient term can no longer be reached with an oversized recipient, since nothing that long parses as an AID; the bound stays, for the message.
                    admit returns the near credential's verified disclosures, so a verifier can re-verify a blinded credential = decision:
                      nid: 9zc89rwz
                      why: >-
                        Refines @0ky6uwqz (imbu-async, plan keri-adoption, 2026-10-17). AdmitResult and OfflineAdmitResult gain blinders: the near credential's disclosures exactly as admit verified them, as one CESR stream (bytes), or None when there were none; the far tuples already carry the same thing per far node (@2esspycr). The caller passes them to verify_acdc or verify_current_acdc as blinders= to re-check the credential's state later. WHY A FIELD: a verifier admits a presentation and is not its issuee, so heti retains nothing for it (the retention rule in ipex.admit, and offline admit keeps nothing at all); the grant's a.blinders are then the only copy, inside a signed message the caller would otherwise have to parse itself. Without them every later verification of a blinded credential refuses with MISSING_BLINDER (e.input.missing.blinder.f), which is what imbu's verifying role hit. Holder and verifier get the same field, so a caller never branches on its role: for the issuee the value is the set derived from its own salt, for anyone else what the grant conveyed or the caller supplied. Rejected having verify_acdc and verify_current_acdc accept the grant and derive disclosures from it: that widens two verbs with a second input form, re-parses and re-checks a grant admit already judged, and couples the verify path to IPEX for one consumer. Rejected retaining a verifier's disclosures in the lockbox: that is the log of presentations received that admit declines to keep, a correlation store Daniel deferred on 2026-08-16. Tradeoff: the disclosures are a snapshot. They read the state as of the chain admit saw, so once the registry takes a later update (a churn or a revocation) a re-verification that reads the newer chain refuses for want of the newer disclosures rather than answering, and the caller needs a fresh presentation, or the Observer-side blinder feed that is the second half of tick 7vhf.
                      children:
                        admit returns only the disclosures the credential's own chain commits to = decision:
                          nid: 00f7u87n
                          why: >-
                            Refines @9zc89rwz, found by the hostile pass on its land (codex, 2026-10-17). keripy vetBinds reads the disclosures a blinded registry's head needs and ignores any others it is handed, so a grant's a.blinders or a caller's blinders= can carry extra disclosures, unrelated to this registry, and the credential still verifies. Returning that input as the disclosures admit verified with would launder whatever rode along into a field a holder regrants from. So AdmitResult.blinders, OfflineAdmitResult.blinders and each far tuple's third element keep only the disclosures whose SAID a blinded update on the credential's own chain commits to (an update's b), in the order given, and are None where there is no chain, a direct far node included. The issuee's retained copy keeps the same filtered set, since that is what it later regrants from. Rejected applying blinding.needed as well, trimming to the latest non-vacuous update forward: a disclosure of an earlier update on this chain is committed to by that chain, so it is this credential's history and not foreign data, and trimming would decide for the presenter what history to pass on. Rejected refusing the grant outright over an extra disclosure: the verdict is sound without it, and a presenter's sloppiness is not the credential's fault. Tradeoff: a verifier cannot tell from the result that the presenter sent extras.

                    ? an issue's in-flight marker is keyed by the facet and the credential, and every marker no live call holds is reconciled = decision
                    : nid: 6x3jtpzh
                      why: >-
                        Refines @0ky6uwqz's INTERRUPTED ISSUE for concurrent issue on one facet (tick 7ssy, plan imbu-donation item heti-inflight-markers, 2026-10-31). MEASURED from imbu 2026-10-30 (tests/control/test_concurrent_anchors.py, 16 issues on one witnessed facet): 14 of 16 markers were overwritten, because the marker was pinned under the facet alone and a second issue that passed _settle_prior before the first's anchor settled replaced it; the first's finish then cleared the second's. Every call still succeeded, so nothing showed it; what was lost was crash recovery, since a crash in that window leaves a kept blinded update that nothing ingests, and the update cannot be rebuilt because its stamp is part of what the anchor seals. Coalesced anchoring (@69ln7vtw) makes concurrent issue the intended case rather than a race. THE SHAPE: the marker is keyed (facet, credential SAID), one per issue; finish clears only its own; reconciliation walks every marker of the facet. A MARKER A LIVE CALL HOLDS IS SKIPPED: the process keeps in memory which issues are running now, as @6ffesq9d keeps the copies a presentation is claiming, and reconciliation passes over those. Without that, an issue that found a running peer's anchor already settled would record the peer's credential and refuse itself with PRIOR_SETTLED, reading a concurrent act as its own retry; a marker no live call holds is exactly one an interrupted call or a crash left. In memory because the KEL anchor and the kept chain are the record that outlives the process, as with @6ffesq9d. MIGRATION: a marker an earlier build pinned under the facet alone is read as the same marker and re-keyed the first time the facet's markers are read, so a lockbox that crashed mid-issue under the old build still recovers. REJECTED a list of SAIDs under the facet key: a read-modify-write that two issues interleave is the overwrite again in another form, where a key per issue needs no read at all.

                    ? A disclosure the granter already holds is reused once its own SAID is recomputed and found to be the one its update committed to; only the rest are derived from the salt = decision
                    : nid: 2tr6lhe0
                      why: >-
                        Decided by Daniel Hardman 2026-11-19 (imbu Q-RV5F, option a), from imbu's issuance profile (imbu .ignored/issuance-cpu-profile-2026-11.md, imbu 192099d, heti cfb381d): keripy's Blinder.blind is argon2id at keripy's low tier, 0.25 s of CPU per call, and a credential paid it twice, once at issue and again at grant, where disclosures() re-derived from the salt the very blinder issue had just made and kept. Together that was 0.49 of 0.575 s issuer CPU and capped one issuer near 1.75 credentials a second. WHAT CHANGES: for each blinded update, a disclosure heti itself derived and keeps (the blinders kept with the credential when it was issued, read from heti's own store and never from an Issuance value, which a caller can build) is used if, re-parsed with its SAID recomputed from its fields, that SAID equals the update's b, it names this credential issued, and the update is at sequence number 1, the only one heti ever kept a blinder for (fix pass on heti#74: a digest match at another sn does not show the salt made it there); a held value that does not parse is ignored, so a damaged row costs a derivation and never the disclosure; any update no held disclosure answers is derived from the salt exactly as before, so a chain grown by churn or revocation still gets the disclosure nobody conveyed. WHY THIS IS THE SAME BYTES: b is the digest of the blinder, so a blinder whose recomputed digest equals b is the committed one, and derivation selects its candidate by the same comparison; what the grant conveys is unchanged, and nothing new is stored, since issue already kept the blinder and every grant already sends it. The recomputation is what makes a held value safe to reuse: a stored or caller-supplied blinder is parsed without verifying its d, so comparing its claimed d alone would let a corrupted or crafted one with the right d and the wrong fields ride a signed grant. A held blinder that fails the check is ignored, not refused, and the update is derived, which is the behaviour before this node. A BLINDER A CALLER CONVEYS NEVER SPARES A DERIVATION (hostile pass on heti#74): derivation is also the granter's own check that an update was made with this registry's salt at its sequence number, which a digest match does not establish, so only values heti derived for this registry may stand in for it. Rejected: trusting the kept row because heti wrote it (a store can be corrupted, and the check costs a hash, not an argon2 pass). Rejected: lowering argon2's parameters (the issuee re-derives with keripy's fixed tier, so it breaks interop). Not here: moving the issue-side blind off the event loop, Daniel's option b, which is its own node. Tradeoff: two paths produce a disclosure, so a test must hold that both give identical bytes.
                heti's registry events are ingested by upstream keripy's own issuer engine, sealed {i, s, d} = decision:
                  nid: 7xcwp495
                  why: >-
                    Refines @7dcltme4 for the move onto upstream keripy (imbu-donation plan, item heti-bup; Daniel chose option A on k1619-design, 2026-10-14). THE ENGINE. heti stops ingesting its own registry events through the fork's Rever, which upstream will not take: Sam Smith ruled on WebOfTrust/keripy#1612 that upd is deprecated and that TEL anchors follow KEL first-seen (put, not pin), and Rever accepts upd and pins anchors (bakobo/keripy 6f95d31 regeventing.py:1497, :1586). In its place each registry event goes through upstream's own issuer engine, keri.acdc.registraring.Registry over a keri.acdc.registering.RegistryStore wrapping the lockbox's RegBaser, built per event with the hab of the rip's issuer and the registry's regk. The engine writes the same sub-dbs heti already reads (evts, tels, heads, ancs, maes, ooes), so chain(), the settle markers and @7wd9j4m4's ingest-then-anchor-then-drain order are unchanged; an event still short of its anchor now comes back False from processEvent rather than raising MissingAnchorError, and the drain is Registry.processEscrows. THE SEAL BECOMES {i, s, d}, with i the registry's SAID. This is forced, not chosen for its own sake: upstream finds and verifies an anchor only by the full triple, in discovery (fetchLastSealingEventByEventSeal, regeventing.py _discoverAnchor) and equally on the explicit anchorMsg(said, number, diger) path, which runs the same triple comparison in _verifyAnchorCouple (upstream 927c0cb8 regeventing.py:291-345). So k1619-options' second way out, handing the engine the couple heti already knows, does not exist. The triple is the KERI spec's Key Event seal binding an event of "some other (external) KEL or other type of event log" (kswg-keri-specification spec-body.md:467); the {s, d} couple heti used is the Source Event seal, which the spec says MAY endorse registry events (:454). Both conform; the triple is what keripy's own issuer writes, so heti's anchors become indistinguishable from stock issuance. Verification is unaffected either way, because vetAnchor matches a seal by digest alone (regeventing.py sealDigests), so every {s, d}-anchored chain heti already issued still verifies. _verifyAnchorCouple also demands the sealing event be fully witnessed, which heti already guarantees by draining only after the anchor settles at toad. Rejected writing the anchor into the store with RegistryStore.putAnchor after heti's own vetAnchor check, which would keep {s, d}: it bypasses the engine's discovery and its witnessing check, so heti would be half-adopting upstream and owning the anchor rule again, the second engine option A exists to avoid. Rejected a keripy PR teaching the engine source couples: option A is explicitly no keripy PR. Also drops the ConflictingRegistriesError arm in verifying._translated, which nothing heti calls raises and upstream does not define. Tradeoff: an event ingested by an older heti and still escrowed, anchored {s, d}, can never be accepted by the new engine; there is no deployed lockbox outside the frozen summit build (heti 75de363), so no migration is written. Group members on different heti versions would derive different anchoring interactions for one proposal; the same pre-release argument applies.
                a chain carrying upd is refused on every pin, and heti issues none = decision:
                  nid: 52nmpc23
                  why: >-
                    REVERSES ONE SENTENCE OF @7dcltme4, "Existing upd chains stay verifiable by heti's own verifier" (heti-bup, 2026-10-14). That sentence was true only because heti verified through the fork, whose vet still accepts upd (bakobo/keripy 910dcb35 regeventing.py:468, :653). Upstream's vet, vetBinds and issuer engine refuse anything but rip and bup at the first step (_normalizeEventRecord, upstream 927c0cb8 regeventing.py:122), so on upstream heti could keep it only by carrying a verifier of its own for a deprecated event, which is the second registry engine option A on k1619-design rejected. So heti refuses every chain carrying a upd, as MALFORMED_REGISTRY naming upd as retired, and checks for it itself before calling the core, so the verdict is the same on the fork pin heti holds until heti-repin and on upstream after it; without that check the suite would pass on the fork and change meaning on the repin. PRODUCTION GOES WITH IT, finishing what @7dcltme4 already ruled and left unbuilt: Registry.issue and Registry.revoke, the public-state path the module docstring keeps "while tick 7vhf lands", are removed, and with them OwnFacet.create_registry, the TUI's registry create and issue --registry, and committed_state's and _link's reading of a public td/ts. facet.registries() and the Registry handle stay, as a view of the per-credential registries a facet has incepted. Who pays: imbu calls create_registry, Registry.issue and Registry.revoke (imbu src/imbu/control/service.py:985, :1204, :1292, :1314, :1394, :1557; presenting.py:559) and moves to OwnFacet.issue and revoke in its own repin, which the imbu-repin item already depends on this one for. Who does not: only heti ever issued upd, and every lockbox holding such a chain is a test, a demo, or the summit build frozen at heti 75de363, which keeps its own pin. Rejected a dedicated error code for a retired event: the only holders are ones heti made, and MALFORMED_REGISTRY with the core's sentence already says what is wrong. Tradeoff: a credential heti issued before this change from a public registry stops verifying anywhere, heti included.
                a group issues as a lone issuer does, one blinded registry per credential, its salt sealed to every member = decision:
                  nid: 8phxpyt7
                  why: >-
                    Refines @7dcltme4 for groups (heti-bup, 2026-10-14). Group issuance and revocation are the last producers of upd (grouping.py _propose_issuance and _propose_revocation, messaging.update at :2621 and :2642), so retiring upd under @52nmpc23 means moving them, and the shape they move to is the lone issuer's. A JOINT ISSUANCE incepts the credential's own registry: the proposer builds the credential, a rip, and the bup blinding its issued state, and the anchoring interaction seals both, so the registry and its first state land at one key event or not at all, as in registries._issue_blinded. propose_registry goes, for @52nmpc23's reason that no registry is chosen by a person any more, and propose_issuance stops taking a registry. THE SALT IS EVERY MEMBER'S. Any member may later propose the revocation or churn, and every blinder on a registry derives from its one salt, so each member must hold it. The proposer mints it and the proposal carries it sealed to each member's current keys, the mechanism @0ky6uwqz already uses for the issuee (blinding.sealed); each member that opens it keeps it under the group's identifier, encrypted as the lone issuer's is, beside the group's retained copy of the credential (@8qjtuw68). WHAT A JOINER CHECKS before signing: the salt opens, the blinder it derives for (credential, issued) at sn 1 reproduces the bup's b, and the rip names the group. That restores what a public upd gave a joiner for free, an update that visibly names the credential it is asked to commit to; without the check a member could be asked to anchor a bup committing to a credential it never saw. A revocation proposal carries no salt, since members hold it, and the joiner checks the bup against the revoked state the same way. Rejected the proposer keeping the salt alone: then only the proposer could ever revoke, and a group whose proposer leaves could never revoke at all. Rejected carrying each blinder in the proposal instead of the salt: it proves the one update and leaves the next member nothing to build the following one from. Rejected leaving groups on upd until a later item: upstream refuses the chain, so a group's credentials would be the only ones heti issues that no stock verifier accepts. Tradeoff: a proposal grows by one sealed salt per member key, and anyone who later holds a member's current keys can read that registry's state history, the same exposure @0ky6uwqz accepts for an issuee.
                ? a facet may incept an empty registry ahead of its credential, and issue into it only while it is its own, salted and empty = decision
                : nid: 0w8jq8p5
                  why: >-
                    Refines @7dcltme4 and @52nmpc23 (heti-bup, Q-GZEJ answered by Daniel 2026-10-14: build it in heti#56). Retiring create_registry left heti with no way to make a registry before the credential it will hold, and two consumers need exactly that: imbu's one-use ballot-receipt pool, which reserves a registry per voter before it knows the receipt (imbu src/imbu/presenting.py:559, @77t5yk28 there), and SEDI presentation registries, whose SAID a holder's Core and Residence name in a.rd before the presentation that lives in it is issued (@4t2zqly8). THE SURFACE. OwnFacet.incept_registry() mints a fresh salt, keeps it encrypted under the facet as issue() does, ingests a rip naming this facet and anchors it alone with the {i, s, d} seal, and returns the Registry handle; the registry is empty, its chain the rip and nothing more. OwnFacet.issue(..., registry=regid) then commits the credential to that registry with one blinded update at sn 1, anchored alone, by the same build, validation, keep-before-anchor and in-flight path as issue() without it. WHAT ISSUE ACCEPTS is a registry this facet incepted (its rip names this facet and is in this lockbox's store), accepted through the engine, whose salt this facet holds, and whose chain is still the rip alone. Anything else is refused before anything is kept or anchored: another facet's registry or one this lockbox never saw (FOREIGN_REGISTRY, one code for both, so the refusal does not tell a caller holding one facet that another facet here owns that SAID, @3v6pr7st), one whose inception never settled (UNSETTLED_REGISTRY), one with no salt here (NO_REGISTRY_SALT), and one that already carries an update (USED_REGISTRY) — which also covers every registry issue() made for itself, so the one-credential-per-registry rule of @7dcltme4 holds whichever way a registry was made. The salt is the facet's own because the issuee's salt handoff (@0ky6uwqz) and every later revoke or churn derive from it; a registry with a salt someone else chose would hand them every future state. Rejected a pool of registries kept inside heti (tick 6xun's primitive, which Daniel kept separate in Q-TMB4): reservation, assignment and publication are the consumer's policy, and the primitive both consumers need is only "a registry before its credential". Rejected accepting a caller-built rip, as the county tests did by hand before this: heti would then sign anchors for an inception it did not make and hold no salt for. Rejected a separate verb issue_into(): the credential arguments and their meaning are identical, and a second verb would drift from the first. Tradeoff: an incepted registry that is never used is a rip anchored in the facet's KEL forever, which shows an observer of the KEL that this facet prepared a registry; a pool sized beyond its use publishes that it was over-provisioned. A credential forgotten while its issue into a pre-incepted registry was in flight leaves an anchored update nobody holds, and heti, reading its store rather than walking its KEL, may then treat the registry as empty again; that needs a forget racing an interrupted issue, and is accepted.
        The v2 registry verifier is written in the fork, core first, shaped for upstream = decision:
          nid: 6sky0f0s
          why: >
            The verifier that ingests and judges rip/bup/upd chains lives in bakobo/keripy, filling
            keripy's own registring.py stub in keripy's idiom, populating the RegBaser scaffolding
            upstream already ships, on a branch shaped as a WebOfTrust/keripy PR that Daniel opens
            himself — the standing rule for that org leaves every act of communication to him.
            Chose the fork over heti-internal because the verification loop is @vky5rj's deferred
            seal-anchored operation either way — the code is identical, only the address differs —
            and contributing it upstream is deliberate strategy (Daniel, 2026-08-14): the scope
            line in @0nx0p6gd lifts only when a second implementation exists, and the reference
            implementation is where a second implementation most plausibly comes from. Sequenced
            CORE FIRST: the party-side verification loop (chain, anchors, bindings, state over
            supplied evidence) lands before the ingest shell (RegBaser commit markers, maes/ooes
            escrow drains), so the tranche's critical path — T3 through T6 consume the core — never
            waits on upstream-idiom polish, and the cost of the upstream shape stays visible and
            severable (review SKP-F3). Fallback, recorded now so a stall needs no new decision: the
            core moves into heti unchanged and the branch becomes a later extraction. The seam
            holds @3qsuwul8's boundary from the other side: keripy-side code owns event processing
            and storage and carries nothing bakobo-flavored — no bakobo-errors, no heti vocabulary
            — while heti owns gathering, policy-free verdicts, the error taxonomy, and recency, so
            the PR stands on keripy's own terms and heti's wrap never leaks a keripy handle.
            Tradeoff: one component serves two masters, and keripy's idiom constrains code heti
            depends on.

        IPEX lands in heti — grant, admit and spurn now, negotiation deferred = decision:
          nid: 6me0wc5r
          why: >
            Closes the question @vyv56d and @9c4etmmp both left open — whether choreographies
            belong to heti or to imbu — in heti's favor, for IPEX; the glossary's heti entry is
            amended in-band with this commit. Chose heti because the exchange is evidentiary
            choreography over KERI-native artifacts with no policy content anywhere in it: the
            participant is a party (@9c4etmmp — verifying a credential makes the verifier a
            signer), heti is the party runtime, and every non-imbu consumer that exchanges
            credentials would otherwise re-derive the ceremony, which is the duplication @q4m7tk
            exists to prevent. imbu evaluates constraints on what was exchanged; placing the
            exchange itself there would drag policy-free machinery into the policy layer and
            leak the boundary the root goal forbids, in the other direction. @n3q7vx's PAP
            responder stays undecided — this node settles IPEX only. The verb set is SUBSET:
            grant then admit, with spurn as the refusal — issuance and direct presentation — and
            the negotiation verbs (apply, offer, agree, the withheld-commitment metadata ACDC of
            :172, contract consummation at agree per :1866) are deferred on tick 3fyx, refused by
            name if requested. Chose the subset because the spec's IPEX section is explicitly
            non-normative and blesses ecosystem subsetting (:1797), no present consumer negotiates
            disclosure — the named flow is imbu's GCD moving between parties that already know the
            schema — and the security-relevant station is grant, where presenter-binding is checked
            (@8sgnrd8g). Terms the recipient must sign ride the grant/admit pair — admit is the
            non-repudiable receipt — which honors @9c4etmmp's governance intent at the strength the
            shipped verbs provide; the stronger consummation ceremony arrives with agree. Falsifier
            for the deferral: a consumer that negotiates. Tradeoff: "heti speaks IPEX" must always
            be scoped honestly to the shipped verbs, and the glossary carries that scoping.

          children:
            A KERI 1.x bridge lets heti adopt a Signify-held AID and present its credential, quarantined from the v2 core = decision:
              nid: 7sh085tq
              why: >-
                Opens why-acdc G17 (tick 6bec): heti and Veridian must present the same SEDI credential, and a holder must move from Veridian to heti without reissue. Veridian rests on Signify and KERIA, which speak KERI 1.x only (KERIA built from cardano-foundation/keria bca7acc, witnesses weboftrust/keri 1.1.26), while every heti path is 2.0. Daniel chose on 2026-10-12 to bridge down to 1.x rather than wait for Signify's 2.0 work or merely document the gap. So heti gains one module, heti.anchored.interop.keri1, with three acts and no others: adopt an AID that Signify created, given the holder's recovery bran and the Signify-encrypted per-AID salt (sxlt), by re-deriving its keys exactly as signify-ts does (controller salt 0AA+bran, sealed-box-open sxlt, stem signify:aid, path ridx/kidx in hex, Tier.low); ingest a 1.x ACDC with its vcp/iss TEL and the issuer's KEL as held evidence; and grant that ACDC to a 1.x recipient as a 1.x /ipex/grant with acdc/iss/anc embeds. It calls the keripy fork's own 1.x helpers (ipexGrantExn, keri.vdr, Hab.incept(version=Vrsn_1_0, secrecies=...)) rather than reimplementing them, because the point is to show interop with keripy-derived 1.x as deployed, not a second 1.x. Fail closed: adoption refuses unless the re-derived current keys equal the key state the witnesses report for that prefix, so a wrong bran or a forged sxlt never yields a usable identity; a rotated AID is refused by name until replaying an existing KEL into the lockbox is built, because Hab.incept can only reproduce inception. Chose a quarantined module over a version switch on mint and grant because heti's 2.0 core is the product and 1.x is an adapter to a stack that will move; the falsifier is Signify and KERIA shipping 2.0, at which point the module is deleted rather than maintained. Not in scope: 1.x issuance, 1.x verification by heti, and the reverse migration from heti into Veridian, which KERIA has no API to accept; each is recorded as a G17 incompatibility rather than built. Tradeoff: a second, deliberately narrow code path whose tests must pin signify-ts's derivation by vectors generated from signify-ts itself, so a silent change on either side shows up as a failing test rather than a failed migration.
        The party-side verb is verify_acdc, and bytes are honest only for affidavits = decision:
          nid: 8wgrc4ld
          why: >
            Sharpens @9c4etmmp's published-versus-exchanged split with the spec's own vocabulary,
            and names the verb. An ACDC is not always a credential: targeted ACDCs (an issuee in
            a.i) confer something on a named party, while untargeted ones are affidavits —
            verifiable, entitlement-free, with "no verifiable mechanism for delegation of
            authority" (:332). That line is load-bearing for security, not just naming (Daniel,
            2026-08-14): a bytes-in verification proves what the artifact IS but nothing about who
            conveys it, so it is honest for affidavit-style evidence and for issuer-side checks,
            and dishonest as "credential verification" — nothing shows the presenter is the party
            the credential was issued to. Credential-style verification therefore rides IPEX, where
            presenter-binding is provable (@8sgnrd8g). The verb is verify_acdc: chose it over
            verify_credential because the object is not always a credential, and over
            verify_evidence because the consume half already owns Evidence as a type meaning a
            bundle of KEL segments (@nh3txp), and one word carrying two meanings in one library is
            the confusion the terminology standard exists to prevent. Tradeoff: two verification
            postures to document, and callers must pick the honest one for their artifact.

        The TEL rules where the spec is silent, pinned = decision:
          nid: 89kk7cft
          why: >
            The ACDC spec leaves a v2 registry verifier's hardest questions to the implementation.
            heti pins each, and each pin has an upstream question filed (upstream-ledger) so a future
            implementer can find the fork in the road instead of diverging silently — the review
            panel's GOV-F3 objection, answered by record rather than by waiting.
            LATEST STATE is the state at the highest-n event that chain-verifies from the rip and
            whose anchor verifies in the issuer's KEL — @3j4skx's "highest-sn state
            cryptographically valid on its own evidence", applied to TELs (upstream-ledger 5qcy). Two
            verifying events at one n are registry duplicity: refuse, name it, in both evidence
            orders (@d6gxvs). A missing anchor establishes nothing, retryably.
            SEQUENCE NUMBERS: n = prior + 1 exactly. The spec says both "strictly monotonically
            increasing" (:2023, permits gaps) and "MUST increment" (:2135); heti takes the strict
            reading and refuses a gapped chain as malformed rather than escrowing it forever,
            because a gap under the loose reading is indistinguishable from an event withheld
            (upstream-ledger 57ud).
            THE SEAL ACCEPTANCE SET: the {s, d} couple and the bare-digest seal are both accepted,
            matched by digest — the spec MUSTs the couple at :1922 and blesses the bare digest at
            :1918, so seal.s is a lookup hint and never load-bearing. Merkle-root anchoring
            (:2916-2924) is refused BY NAME (tick 4qij), not as a generic unanchored — a
            plausible-but-wrong verdict on an anchored registry is the exact failure @wrhnq3's
            taxonomy exists to prevent. Multiple seals per KEL event are tolerated (upstream-ledger 7skf).
            THE BINDING EQUALITIES are first-class obligations: the update's td MUST equal the
            presented ACDC's d, and when the ACDC carries rd it MUST equal the rip's d, alongside
            anchoring-controller == rip.i. v2 ACDCs are unsigned; the anchored td is the issuer's
            only commitment to the credential, so without these checks a revoked ACDC presented
            with a sibling registry's issued chain passes every other test (review SEC-F1 — the
            finding that reshaped the catalogue's V group).
            DIRECT VERSUS INDIRECT: registry evidence for the ACDC's SAID elects the indirect path;
            the direct case (:1667, seal is the ACDC's own SAID, one state) applies only when no
            registry evidence exists; evidence of both is a conflict refused by name — duplicity
            one level up. An rd-less ACDC (:2019) verifies with the binding direction it actually
            has, and the verdict names the weaker one-directional basis so the caller's policy can
            care (review PRV-F4); heti-ISSUED ACDCs always carry rd, because the GCD wants
            discovery and its issuer is already public.
            Tradeoff: heti is stricter than the text — a registry another implementation accepts
            under a looser reading may be refused here — accepted because every loosening is a
            named, recorded step rather than a silent default.

          children:
            A direct credential stands only on a digest seal, under a schema that forbids rd = decision:
              nid: 8k0xerwm
              why: >-
                Carries keri-conformance-suite decision 947dh20t (sedi-1 direct-issuance, Daniel 2026-10-20, Q-BZB9) into heti's verifier, as Daniel chose over publishing kcs cases ACDC-0210 and ACDC-0211 as heti failures (Q-WGX2). The direct path accepted any seal in the issuer's KEL whose digest is the ACDC's SAID, under any schema. THE RULE, for verify_acdc's near credential and every direct far node alike: a credential presented with no registry evidence stands only when (1) its schema forbids rd, meaning the schema's top level lists no rd and closes with additionalProperties false, and (2) a standing event of the issuer's KEL carries the digest seal {d} naming its SAID, exactly that mapping and nothing more. A credential whose schema admits rd refuses as DIRECT_REGISTRY_ADMITTED (e.proof.credential.registry.f): it could have named a registry and did not, so its direct seal does not commit it, and this also refuses a credential that names rd yet is presented without its registry. A seal that names the SAID in another shape, {s, d}, {i, s, d} or a bare digest, and no {d} seal anywhere, refuses as DIRECT_SEAL_SHAPE (e.proof.anchor.shape.f). No seal at all keeps UNANCHORED, retryable. A schema heti does not hold already refuses earlier with UNKNOWN_SCHEMA (e.state.missing.schema.f), which the kcs heti adapter grades incomplete, matching sedi-1's withheld-schema reading. issue_direct refuses to issue under a schema that admits rd (the same code), because heti must not mint a credential its own verifier refuses; its {d} seal already has the accepted shape (registries._direct_seal_said). THE CALLER CHOOSES, STRICT BY DEFAULT (Daniel, Q-VKDE option B, 2026-10-20, relayed by the keri-adoption PM): verify_acdc and issue_direct take strict_direct, keyword-only and a bool, default True. True is the rule above; False is ACDC v1.0 line 1667 as heti read it before, any schema and any seal of the issuer's whose digest is the SAID. Applying the rule to every credential with no way out was built first and measured: kcs ACDC-0210 and 0211 passed, but five acdc-v1.0 cases (ACDC-0001, 0002, 0017, 0024, 0063, SHOULD valid) flipped to fail, because the spec allows exactly the direct issuance under an open schema that lists rd that sedi-1 forbids, and SEDI-only scoping could not help since those sedi-1 cases use kcs's own schemas. So the rule is a profile choice, and the caller who knows the profile selects it; the kcs heti adapter passes False for acdc-v1.0 requests once the adapter protocol carries the request's profile. The default is strict because heti fails closed (@89kk7cft): the rule closes a soundness hole, an issuer putting a revocable credential beyond revocation by leaving out rd, that exists in every ecosystem, so loosening it is the named, recorded step. admit, verify_current_acdc and the offline paths take no keyword and are strict. Rejected scoping the rule to SEDI schemas the way _demand_sedi_profile_pin is scoped, which grades sedi-1's own cases wrong; rejected a profile name as the keyword's value, which would make heti's API track kcs's profile list when the choice is binary. Rejected accepting a seal of another shape when a {d} seal is absent, which leaves a registry event's {s, d} or {i, s, d} anchor, written for a TEL event whose SAID collides with nothing, readable as a direct commitment. The forbids-rd test is syntactic, as 947dh20t states: a closing subschema may still admit some registry SAID, so it counts as admitting rd. A top-level patternProperties pattern that matches rd lists it as surely as properties does, so it counts as admitting rd too (codex's hostile pass on this land, p1.1); composition keywords need no reading, since under a top-level additionalProperties false nothing they say can admit a property the top level did not list. DIRECT_REGISTRY_CONFLICT still uses the loose any-seal reading, since there any seal naming the SAID beside presented registry evidence is the duplicity it names. Tradeoff: under the default, every direct credential issued under an open schema, which is what heti's own tests and heti-wallet's used, no longer verifies and can no longer be issued unless the caller passes strict_direct=False; such issuers must close their schemas, issue through a registry, or opt out by name, and heti's public API carries one more knob. And no aggregate (acg) is ever direct: a fixed-field ACDC requires every field, so an acg with no registry still carries rd, empty, its schema must admit rd, and it stands only on a registry, which is also how sedi-1's model reads any credential that carries rd.
        recency bounds the KEL observation; currency belongs to the evidence = decision:
          nid: 3t2th0fp
          why: >
            The volatile tier's promised per-verify recency policy (@j5r4mt, tick 5hmx) lands, and
            its honest meaning under v2 registries is narrower than the v1 intuition it was
            specified against. What heti can promise, it already owns: every TEL event MUST be
            anchored in the issuer's KEL (:1669), and heti fetches that KEL through the watcher set
            with corroboration. So recency — a required keyword with no default on every
            revocation-consulting call, TypeError when absent, exactly as @j5r4mt and the C3
            catalogue row always said — means THE KEL EVIDENCE BEHIND THE ANCHOR CHECKS WAS
            OBSERVED WITHIN THIS WINDOW, refusing retryably when staler. What it cannot mean is "no
            newer revocation exists": a later update's seal in a fresh KEL is a bare {s, d}, not
            attributable to this registry without its event, and the spec's own answer to withheld
            updates is the relying party's refusal-to-transact policy (:2323) — which is policy,
            and heti holds no policy seam (@3pszqp). Chose explicit as-of reporting over a
            freshness guarantee the artifact class cannot deliver: the verdict carries the verified
            head's position, each consulted KEL's observation age, and the silence caveat — the
            same omission honesty as Agreement.silent (@oiuds2). This is @tax6he's predicted
            falsifier arriving on schedule (the omission that threatens a sealed artifact is a
            withheld revocation), and the answer is the one that node forecast: report the bound,
            never invent the assurance. When evidence in hand contains a later verifying event than
            the one the presenter relies on, the later state wins — evidence is evidence.
            Tradeoff: a heavier verify signature wherever revocation matters (priced at @j5r4mt),
            and a promise that sounds weaker than competitors' because it declines to lie.

        Presenter-binding is checked at grant, against current key state = decision:
          nid: 8sgnrd8g
          why: >
            For a targeted ACDC presented through IPEX, the grant's signature MUST verify against
            the CURRENT key state of the AID named in a.i, or the exchange is refused by name. The
            spec grants the issuee the capability of verifiable presentation (:312) and never
            states the verifier's obligation (upstream-ledger 5u4y), so heti states its own — and states
            CURRENT deliberately, because the pinned keripy Exchanger verifies exn signatures
            against whatever establishment event the signer names (peer/exchanging.py:107-108),
            which admits keys the issuee has rotated away — the superseded-key thief's window,
            recorded upstream as upstream-ledger 5lnt. The issuee's KEL is gathered through the same
            watcher-set corroboration machinery as the issuer's, governed by the same recency, and
            the verdict reports each KEL observation's as-of separately (review SEC-F3) — the
            honesty @3t2th0fp requires, applied evenly. Checked at grant time, not earlier, because
            the spec permits an exchange to begin from an AID not yet correlated to the issuee
            (:344). Untargeted ACDCs have nothing to bind to and take the affidavit path
            (@8wgrc4ld). Tradeoff: a credential presentation costs a second KEL gather, priced as
            the difference between verifying a credential and verifying its bytes.

        The issuee is whatever the fork's iseaid says, never a hand-read a.i = decision:
          id: u75gb3uv
          why: >
            @8sgnrd8g says presenter-binding is checked against "the AID named in a.i", and that
            phrasing was the whole bug: heti read the attribute section directly and an aggregate
            ACDC has no attribute section to read. `a` and `A` are an alternate pair in the fork's
            field domain (core/serdering.py:501) and acdcmap refuses both or neither, so an acg's
            issuee lives in a blinded block inside `A` and sad.get("a") is None for every one of
            them. Measured 2026-09-14, three things followed at once: STRANGER_PRESENTER never
            fired, so a stranger could present somebody else's aggregate credential and walk away
            with a signed receipt; presenter reported None, which by @8wgrc4ld means AFFIDAVIT, so
            heti misreported what the artifact was; and retention never fired, so the issuee's own
            facet could not keep its own credential (@368skmjs). The spec is not ambiguous —
            targeting turns on "the presence of the Issuee field in the Attribute or Attribute
            aggregate sections" (:126), and of the worked example's aggregate element 1 it says
            "the value of the i field is the Issuee of the ACDC" (:930).
            Chose to ASK THE FORK rather than widen heti's own lookup to cover `A` as well.
            SerderACDC.iseaid already resolves both forms and has since Sam's d95850f66; keripy's
            vdr verifier was routed through it by dhh1128's WebOfTrust/keripy#1529, and keripy's
            SEDI worked examples assert targeting with `near.iseaid is not None`. A second lookup
            here would be a second opinion about what an ACDC's issuee is, held by the party that
            does not define it — the @wrhnq3 failure shape, where heti's answer and the verifier's
            answer diverge silently. The rule this node states is the general one, not a patch for
            acg: heti never reads an issuee out of a section by hand.
            Tradeoff, and it is real: iseaid reads element 1, and element 1 is a POSITIONAL
            CONVENTION agreeing with the spec's example, not a mandated slot — the blinding
            rationale says array position is arbitrary (:694). heti now agrees with the fork about
            where an issuee lives, which is the right thing to be wrong about together, but it is
            agreement rather than a guarantee. The larger gap is tick 4gnp: the issuee block is
            itself selectively disclosable (:958), so a withheld one is indistinguishable at the
            point of the check from a genuinely untargeted credential, and binding means nothing
            for aggregates until the disclosure design rules on mandatory disclosure. Not fixed
            here, because it is a schema-and-policy decision and this is a code one.
          children:
            A presentation that hides whether its credential names an issuee is refused as incomplete = decision:
              nid: 2zj4n54h
              why: >-
                Closes tick 4gnp's verifier half, tick 5tzo (kcs sedi-1 case ACDC-0129) and tick 6m4b, approved by Daniel 2026-10-20 (Q-YRDX). admit bound the presenter only when iseaid read an issuee, and iseaid returns None for three different things: a credential that names no issuee, an attribute section compacted to its SAID, and an aggregate whose element 1 travels as its SAID. Only the first is an affidavit. The other two are a credential whose targeting the presenter has chosen to hide, and treating them as untargeted let anybody, the thief included, present a stolen credential and take away a signed receipt. THE RULE: admit, online and offline, refuses by name (e.input.missing.issuee.f, ISSUEE_UNDISCLOSED) when the presented credential's issuee position is concealed, which is a compacted a section, a compacted A section, or an A whose element 1 is a SAID string. It refuses whoever the sender is, the issuer and the issuee included, because the rule is about what the bytes let a verifier decide and a sender cannot make undisclosed bytes decidable by being the right party. Chose refuse over reporting presenter None, because None means affidavit (@8wgrc4ld) and that is the misreport this closes. Chose a missing-input code over a proof failure because nothing was shown false; sedi-1 grades this incomplete (its aggregate-issuee choice), and an e.input.missing code is what the kcs heti adapter grades incomplete. Kept positional with iseaid (@u75gb3uv): an aggregate whose element 1 is disclosed and carries no i is untargeted, exactly as keripy reads it, so this adds no second opinion about where an issuee lives, only a refusal where the fork's answer is unknowable. verify_acdc is unchanged: it judges bytes and claims no presenter, so a compacted credential still verifies there. Rejected requiring the schema to demand element 1 as the whole answer (the @4trv8p9d posture): heti cannot check that for schemas it did not write, and a verifier must not accept on the hope that one was written well; the schema requirement stays as a second line. Tradeoff: a holder who compacts its own targeted credential for privacy can no longer present it over IPEX; it must disclose the issuee position, which heti's disclose already always does for aggregates.

        heti issues acm/JSON; the verify path accepts what SerderACDC parses = decision:
          nid: 2ce9tr0y
          why: >
            The serialization-kind decision @0nx0p6gd's plan deferred to a measured look, now
            measured (2026-08-15). heti-issued ACDCs and registry events are acm field-maps in
            JSON: every v2 builder in the fork defaults kind=Kinds.json (acdc/messaging.py:15,
            :46, :77), the v2 IPEX builders inherit the hab's kind and heti's habs are JSON, and
            the spec's worked examples — the only conformance vectors that exist — are JSON
            throughout. Chose to follow that grain rather than lead with act/CESR-native
            fixed-fields, which nothing yet consumes and whose compactness heti has no consumer
            demanding; when one appears the builders already take kind=. The VERIFY path is
            deliberately wider than the mint choice: verify_acdc accepts whatever SerderACDC
            parses — JSON, CBOR, MGPK, CESR-native — because the presenter chooses the kind on
            the wire and a verifier that only speaks its own mint would silently narrow the
            contract (review CSR-F3); the catalogue exercises at least one non-JSON kind.
            Tradeoff: heti's own artifacts are bulkier than CESR-native until a consumer buys
            the switch.

        Anchoring accepts the nonce seal shape defined by the pinned KERI protocol = decision:
          id: og5x3ob4
          why: >
            The SEDI challenge ceremony anchors a nonce with keripy's SealNonce {nd}, while
            OwnFacet.anchor currently rejects that shape before it reaches the interaction event.
            Accept exactly {nd} and validate its value with keripy's Noncer, the same primitive
            used by the pinned seal cast. Rejected treating nd as a Diger: Noncer also accepts
            salty nonce codes, so digest-only validation would reject protocol-valid challenges.
            Rejected accepting arbitrary extra fields: they would be recorded in the KEL without
            belonging to a recognizable seal. The anchor still writes the caller's value unchanged
            and does not decide whether that nonce answers any particular challenge.

        The produce half's registry lifecycle rides anchor, RegBaser, and its own verifier = decision:
          nid: 7wd9j4m4
          why: >
            T3's shape, in four choices. THE API is facet-affine, matching @3v6pr7st (credentials
            have affinity for facets): OwnFacet.create_registry() builds and anchors a rip and
            returns a Registry; Registry.issue(...) builds the ACDC (acdcmap, most-compact SAID,
            rd always present per @89kk7cft) and the upd binding it issued, anchors, and returns
            the conveyable artifacts as genus-pinned bytes — ACDC, the TEL chain, and the KEL
            evidence, the same bytes-are-the-artifact shape as @8vhr5458; Registry.revoke(...)
            anchors the revoking upd. Every mutator obeys settle-then-stop (@0jqunqv7): a prior
            act short of toad is resumed, never doubled.
            THE SEAL rides OwnFacet.anchor(seals=...) unchanged: a registry seal is the {s, d}
            couple, anchor() preserves order and does not interpret seal contents, and if the
            produce plumbing turns out to assume the delegation-era {i, s, d} shape anywhere,
            that assumption is the bug, not this design.
            THE STORE is keripy's RegBaser inside the lockbox's environment (one environment per
            home, @3qsuwul8 owning its lifetime), written through the fork's own Rever ingest —
            heti's produce side runs its own events through the verifier it ships, so an event
            heti cannot verify is an event heti refuses to have issued. Chose that over a private
            bytes-store because it dogfoods @6sky0f0s's verifier on every issuance and makes the
            acceptance markers (tels/heads) the settle state rather than a parallel bookkeeping.
            THE ORACLE for the whole lifecycle is vet() from keri.acdc.registring: produce output
            must verify through the T2 core, which was itself proven against the spec text's
            vectors — as close to an external check as an ecosystem of one can get (@0nx0p6gd's
            scope line). Tradeoff: T3 cannot start until the T2 branch is merged and the pin
            bumped, a sequencing cost the plan already priced.
          children:

            An artifact verb settles a foreign prior act, then refuses retryably = decision:
              nid: 0cg5rn57
              why: >
                Surfaced during T3 implementation (2026-08-15) because @0jqunqv7's settle-then-stop
                contract says a mutator that finds the prior act short of toad settles THAT and
                "stops, returning the key state it settled" — and an artifact-returning verb
                (issue, revoke, create_registry) has no key-state channel to return through. The
                shape chosen: when the short act is this verb's OWN prior attempt, settling it IS
                the verb — the resumed artifact returns, resume-never-double exactly as the parent
                intends; when the short act belongs to a DIFFERENT verb, the mutator still settles
                it (the receipting debt is the facet's, not the caller's) and then refuses with
                e.state.pending.prior.r, a retryable leaf, creating nothing new — so the retry
                lands on a settled facet and proceeds cleanly. Rejected returning the foreign
                act's artifact (a type lie) and refusing without settling (which would strand the
                debt on whichever caller shows up next, forever). Divergence from the facet verbs'
                silent-stop shape exists only where the return type forces it. Known corner,
                ticked rather than solved: a caller who recovers a short create_registry through
                publish() and then calls create_registry again gets a second registry — the same
                double-mint exposure @0jqunqv7 priced for facets, one level up. Tradeoff: one more
                retryable leaf for callers to handle.

            Issuance returns its credential SAID with the artifacts = decision:
              id: yzfddgvy
              why: >-
                Registry.issue already knows the credential SAID when it builds the update,
                and its settled retry rebuilds and checks that same SAID against the update.
                Return it as Issuance.said so a bulk issuer can index and revoke each copy
                directly. Rejected making imbu scan OwnFacet.credentials after every issue:
                scanning an ever-growing set makes bulk issuance quadratic and makes a
                consumer recover an identifier heti has already established. Also rejected
                asking imbu to parse the genus-pinned ACDC, which leaks heti's wire framing
                into an application for no independent verification benefit. The field is the
                SAID of the returned acdc bytes on both fresh and resumed issuance.

            Sam's SEDI identifier vectors are byte oracles, not valid KELs = decision:
              id: zfvl2enr
              why: >-
                Sam Smith's ec307cd74 test_sedi.py puts each next Ed25519 public key directly
                in the inception event's n field. That reproduces his five published AIDs,
                but KERI requires n to contain next-key digests: the pinned keripy raises
                InvalidCodeError (Unsupported Digest code=D) while reading the event's
                ndigers, before the event can become key state. A valid habitat instead
                commits to the digest of that key and necessarily has a different AID; each
                registry SAID also changes because its rip includes the issuer AID. Keep an
                isolated test that derives Sam's exact bytes and names their invalidity,
                while every live heti mint and registry act uses the valid digest form.
                Rejected changing the KEL verifier or hab key commitment to fit a fixture:
                that would turn a reproducible test vector into an invalid live identifier.
                Supplying deterministic signer and witness seeds and a fixed registry dt in
                tests exercises the real paths without adding a public key-import API.

            An issuance or revocation reads its issuer's KEL only when a caller asks for it = decision:
              nid: 7jv6je6c
              why: >-
                Measured 2026-10-30 for imbu-kel-growth (plan imbu-donation), from keri-bench's bench-targets finding that imbu's anchored-to-witnessed grows about 0.65 ms for every credential the issuer already holds (keri-bench docs/targets-2026-10.md, imbu 670a3d8). py-spy and cProfile over 1,522 sequential issuances on one witnessed issuer put 77% of the growth in OwnFacet.kel(), which Registry issue, direct issue, revoke and the group yield call to fill the kel field of Issuance, DirectIssuance and Revocation: it clones every event of the issuer's KEL with its signatures and receipts, so each issuance pays for every credential before it (22 s per 100 issuances at about 150 events, 207 s at about 1,450). imbu, the only production consumer, never reads Issuance.kel and reads Revocation.kel only to answer a revocation. DECISION: the kel field stays, under the same name and type for every reader, and is filled on first read. It is a data descriptor on the frozen dataclass: the constructor takes either the bytes, as before, or a zero-argument callable, and heti passes the facet's bound kel method, so the clone happens once, when and if somebody reads the field, and the bytes are kept on the instance after that. Equality and repr read it like any other field. WHAT CHANGES FOR A READER: the bytes are the KEL as it stands at the first read rather than at the moment the verb returned, which is a superset of what the verb anchored on (a KEL only grows, and a recovery rotation that supersedes events is the one exception, after which the artifact says what the issuer now holds); and the first read needs the lockbox still open, since the clone reads its store, and refuses with heti's closed-lockbox error otherwise. Rejected dropping the field and asking callers for facet.kel(), which breaks every caller and test that reads it for no gain over deferring it. Rejected an incremental cache of KEL bytes per facet, which keeps a growing copy of the KEL in memory and must notice receipts arriving late for events it already cached. Rejected cloning only the events since the registry's inception, which is not a KEL a fresh consumer can verify (@8vhr5458). Tradeoff: a caller that reads kel long after the verb gets a later KEL and must hold the lockbox open to get it.

        verify_acdc lives on the Lockbox and gathers for itself = decision:
          nid: 5j6lwe52
          why: >
            The shape @8wgrc4ld's naming decision left open, fixed in three parts. WHERE: an async
            method on Lockbox — the party is the verifier (@9c4etmmp) and the lockbox is the
            party's runtime, holding the contacts, watchers, and OOBI machinery gathering needs;
            a module-level function could not hold the tiered cache (@wklziv's reasoning, reused).
            WHAT GROUNDS RECENCY: verify_acdc GATHERS THE KELS ITSELF through the watcher-set
            machinery, so the observation instants recency is measured against are heti's own.
            Rejected, for this slice, a variant taking caller-supplied Evidence: a caller-asserted
            observed_at is provenance, never a claim (@nh3txp), so recency computed on it would
            let an assertion satisfy a security bound — the exact quiet degradation @j5r4mt made
            recency first-class to prevent. The falsifier is a consumer with its own trustworthy
            gathering that needs the pure path; it then arrives with explicitly weaker semantics,
            stated at the signature.
            WHAT THE VERDICT CLAIMS: everything verified and nothing more (@tynop7's standard).
            It carries the ACDC's SAID and schema SAID, the registry head's position and state,
            the binding direction actually established (mutual when rd is present,
            registry-to-ACDC only when not — @89kk7cft), each consulted KEL's as-of
            (@3t2th0fp, @8sgnrd8g), and the silence caveat. It NEVER asserts presenter-binding:
            a bytes call has no presenter, so the field is absent rather than false, and the
            IPEX path (@6me0wc5r) is where a presenter claim can exist at all. A targeted ACDC
            therefore verifies from bytes without becoming a credential check — the caller who
            treats it as one is making the exact mistake @8wgrc4ld names, now visible in the
            verdict's shape instead of hidden in prose. Rules are SAID-verified and surfaced as
            text, never interpreted (@3pszqp). Edge-bearing ACDCs refuse by name (tick 2esz).
            Tradeoff: no offline/pure verify this slice, and every verify pays a gather.

          children:
            heti admits all three ACDC message types, and checks the one thing keripy leaves unchecked = decision:
              nid: 4czy0v2y
              why: >-
                heti admitted acm and act and refused acg, and the spec names all three: "an ACDC itself has a message type of either acm, act or acg" (ACDC spec-body.md:3067, read on trustoverip/kswg-acdc-specification upstream/main 2026-08-28, and confirmed identical to the working branch it was first quoted from). So this was heti's whitelist lagging the spec rather than a position heti held, and arf-interop's SEDI work was blocked on a gap nobody had decided to have.

                ADMITTING acg IS NOT A SECOND VERIFICATION PATH. verify reads the schema, the edge section, the issuer and the rules, and does not read the attribute section at all -- so the aggregate form travels the same road the attribute form does. ace stays refused deliberately: keripy lists it among the compactable ilks and it has no row in the spec's message-type table, and a whitelist that grows to "whatever keripy will parse" has stopped being a whitelist.

                WHAT THE AGGREGATE FORM DOES ADD IS A CHECK KERIPY DOES NOT MAKE, and it was measured rather than assumed (~26iw, 2026-08-28). An expanded aggregate whose zeroth element -- the AGID -- has been altered PARSES CLEANLY, keeps the altered value in sad["A"][0], and carries a SAID BYTE-IDENTICAL to the honest credential's. That is not a defect in the SAID and not a bug to report as one: an ACDC's SAID is computed over its most compact form, where the aggregate section IS the agid recomputed from the blocks, so the label a disclosure presents is outside what the SAID covers. keripy enforces the other direction -- tamper a disclosed block and SerderACDC's round-trip refuses it -- so the two halves together cover the section and neither covers it alone. heti therefore recomputes the aggregate from the blocks it was shown and refuses a credential that does not derive the identifier it presents itself under. THE CONSEQUENCE IS CONCRETE rather than theoretical: any consumer that reads sad["A"][0] as "which aggregate is this" is reading attacker-chosen bytes, and bakobo/arf-interop's disclosures_from_aggregate does exactly that. Only the disclosed form needs it; a compact aggregate is a bare string with no blocks to re-derive it from, and keripy already refuses a compact form whose agid disagrees with the ACDC's SAID.

                PRESENCE WAS THE WRONG QUESTION FOR TWO SECTIONS, and it is the same mistake twice. A fixed-field ACDC requires every field and spells emptiness as an empty map (spec-body.md:3018), so act and acg ALWAYS carry e and r. Asking whether the key exists therefore refused every act and every acg on an edge section that says nothing -- heti had claimed act support since the whitelist was written and could never have delivered it, which no test caught because no row exercised act -- and reported an empty rules section as the literal text "{}", a section saying nothing rendered as though it said something. Both now ask whether the section has contents. The edge deferral itself is untouched by that correction: a credential with real edges is still refused, and what changes is only that an empty section stops counting as edges.
            A lockbox's key-state policy decides what a verify consults for an issuer's key state = decision:
              nid: 58m9nwx0
              why: >-
                Revises @5j6lwe52's "every verify pays a gather" (why-acdc G8 follow-up, tick 5dja; Daniel, Q-A7DP, 2026-10-13). This node first proposed an in-library KeyStateKeeper; Daniel rejected it as reinventing the watcher (Q-W549) and chose a watcher service instead (Q-WE44, 2026-10-14), now bakobo/watcher v1 (watcher @0h7nnp28). Its second text made heti ask the watcher and never the issuer's witnesses, categorically; Daniel rejected that too (Q-QBWH, Q-PFW2, 2026-10-14): heti may or may not run beside a watcher, must know whether one is available and whether to use it, and must know its scope, because a caller can ask about an identifier the watcher knows nothing about. Never asking the issuer's witnesses is sedi's G8 policy, and a library should supply the means and let the deployment choose. Measured before this node: verify_acdc, verify_current_acdc, the online IPEX admit, the Observer's batch judgment and the offline admit each re-fetch the issuer's KEL from the issuer's own witnesses (verifying._observe calling Lockbox._resolve_other), and the offline admit attempts the same fetch and is refused by the dead network (tests/offline/test_presentation.py). The fetch names only the issuer AID, but whoever runs those witnesses, which under the deployment's requirements is the state, learns when and from what address every verification of that issuer's credentials happens.

                EACH LOCKBOX HOLDS A KEY-STATE POLICY, AND THE POLICY CHOOSES WHAT TO CONSULT. Lockbox.create and Lockbox.open take key_state=, any object with plan(*, aid) returning an ordered sequence of steps; one policy serves every verify the lockbox makes, and nothing is chosen per call. A step names a place to learn key state from: AskWatcher(watcher), any object behind the existing Watcher port; AskWitnesses(), the gather @5j6lwe52 made every verify pay; or UseHeld(), the KEL the lockbox already holds, judged by the instant it last learned it. heti walks the plan in order and stops at the first step that yields an observation within the caller's recency. The plan is data rather than code, so the policy decides what is consulted and heti still does every consulting and every measuring: no policy can assert an age, mark evidence fresh, or skip the replay, and nothing a holder or caller supplies sets the age (@3t2th0fp). Because plan receives the AID, a policy can carry its own idea of each watcher's scope, consult several watchers, or route different issuers differently. The default is Consult(AskWitnesses(), UseHeld()), which is exactly today's behaviour, so a lockbox nobody configures verifies as it did before this node. sedi's G8 configuration is Consult(AskWatcher(remote), UseHeld()), with no witness step anywhere.

                HOW A STEP ENDS SETS WHETHER THE PLAN GOES ON. A step that cannot help with this AID passes to the next: a watcher that answers e.state.missing.watch.f is saying the AID is outside its scope (watcher @69rmw985), which is how heti learns scope when the policy does not declare it. A step that fails retryably also passes on (watcher unreachable or timed out, a 5xx, e.state.pending.poll.r, a witness gather short of its threshold), and so does an answer older than recency. A permanent refusal stops the plan and surfaces unchanged, because trying another source past it would fail open: an answer unsigned, signed by another key or bound to another nonce (e.id.invalid.watcher.f), and duplicity (e.state.conflict.duplicity.f, the code the watcher and heti already share). A plan that runs out raises the last step's refusal, so a policy with no fallback refuses by the watcher's own code, and STALE_OBSERVATION when what ended it was age. Several watchers are consulted one after another, not pooled: v1's watcher is one service trusted because the enterprise runs it (watcher @9jltusuf), and gather stays the port for a caller that wants Byzantine pooling of independent sources.

                REMOTEWATCHER IS THE CLIENT FOR BAKOBO/WATCHER. It is keyword-only, RemoteWatcher(url=, aid=, key=, timeout=), in the consume half, @w3r5nk's phase 2. It reads GET /v1/watcher/kel/{aid}?nonce=<fresh> from the enterprise's watcher, signs the request with the verifier's fiki key (RFC 9421, fiki.REQUEST_MINIMUM), and accepts the answer only when fiki.verify_response proves it was signed by the watcher AID pinned at construction over RESPONSE_MINIMUM plus Content-Digest, so the nonce binds it to this read and a recorded answer cannot serve a later one (watcher @05q2kqc4). The answer is bounded before it is parsed: its body counted as it arrives against the consume half's key-history cap (@43yrwwmz) grown for base64 inside JSON, refusals included since their signed code decides whether a plan goes on, its aid equal to the one asked, its ages finite and non-negative or null. The KEL it returns is replayed into the lockbox as a gathered KEL is: keripy checks signatures and the receipt threshold (@lg5q7y) and duplicity is read as before (@d6gxvs). The watcher polls witnesses on its own clock and never on a read (watcher @33djwkwg, @0r08wyf9), so under a policy with no witness step nothing the issuer's hosts see follows a presentation.

                RECENCY IS MEASURED FROM THE WATCHER'S AGE. The answer carries age, the seconds since the watcher last completed a successful poll of the AID, measured on the watcher's clock when it answers (watcher @8zlvnr79). heti adds the read's own elapsed time and records the observation instant as now minus that sum on the lockbox's own clock, so recency keeps its meaning with no clock agreement between hosts. A null age (never polled, or the watcher's clock stepped back) is e.state.pending.poll.r, the watcher's own code for the condition. The watcher is trusted because the verifier's enterprise runs it, as heti trusts its own Observer's arrival instant (@347crmn4), and its material is still replayed rather than believed. Segment gains age and attempt_age, defaulting to 0.0, which is what a first-hand witness answer means, so the port carries them; WitnessWatcher and gather are otherwise unchanged.

                THREE THINGS DO NOT CONSULT THE POLICY. The lockbox's own identifiers are current at any age: their KEL is its own store, so a verify of something the lockbox itself issued asks no one (imbu's management checks verify under its own issuing AID). The offline admit plans UseHeld() alone whatever the policy says, and opens no socket at all (@4y3slxc2). verify_nonce_seal refreshes the challenged AID from that AID's own witnesses as before: the challenge is answered by anchoring a nonce just now, which no polling schedule sees in time, and the challenged AID is the presenter, who already knows it is being challenged. add_other and OtherFacet.refresh stay explicit fetches the operator asks for; add_other still tells the issuer's witnesses roughly when this verifier first met the issuer, which this node does not close (tick 5jwb). The Observer's batch judgment goes through the same _observe and so follows its lockbox's policy.

                PERMANENCE IS REDRAWN ON THE SAME PRINCIPLE. @79mnwny6 refuses a superseded anchor permanently only on a fresh gather, because from stored evidence the issuer may since have anchored again. Fresh now means the step that answered this verify was AskWitnesses and its gather succeeded, or AskWatcher and the watcher's age is within recency and its latest attempt succeeded (attempt_age at least age, so no poll has failed since the one that succeeded). UseHeld, or a watcher whose last poll failed, refuses UNANCHORED retryably. A recovery (G16, tick 5aiq) is therefore detected by the next successful gather or, through a watcher, by its first successful poll after the recovery reaches the witnesses: within one polling interval plus jitter plus a poll's timeout while polls succeed (watcher defaults 60 and 30 seconds).

                WHAT A VERIFIER WHOSE POLICY SKIPS THE WITNESSES LOSES. (1) Online freshness: an online verify sees the issuer's key state as of the watcher's last successful poll rather than as of the verify, so a rotation or recovery published in between is missed for up to one polling interval. Registry state is unaffected, since revocation still comes from the presented TEL or the Observer. (2) A dependency: past one recency such a verifier verifies only while its watcher answers, and the watcher refuses an issuer until an operator enrols it. (3) The silence caveat: a watcher-sourced Observation carries no silent witnesses, since the watcher counts its threshold itself and per-witness ages are not yet mapped onto the verdict. (4) What the watcher learns: which issuers this verifier asks about and when, which is the enterprise's own service learning the enterprise's own traffic. A lockbox on the default policy loses nothing and gains nothing.

                REJECTED: the in-library KeyStateKeeper that refreshed every contact on a jittered schedule (this node's first text, 34588bd), as reinventing the watcher (Q-W549). A watcher plugged straight into the lockbox with a fixed rule for when to ask it (this node's second text, ee6b44c), as baking one deployment's policy into a library (Q-PFW2). A policy that computes the Observation itself: it would let configuration assert an age, which @3t2th0fp keeps out of every caller's hands. A per-call override of the policy: nothing needs it yet, and it would put the privacy property of a deployment in every call site rather than in one place. Asking the watcher from add_other: the watcher refuses an AID until an operator enrols it, so it cannot provision.

                Tradeoff: heti's public API grows a policy object and three step types where a single watcher= would have served sedi alone. In exchange a deployment chooses, per identifier, between the issuer's own witnesses (fresh as of the verify, and seen by the issuer) and its own watcher (fresh as of the last poll, and unseen), and a deployment that chooses nothing keeps today's behaviour.
        IPEX verbs are facet verbs over bytes; heti still carries no transport = decision:
          nid: 8ht325vx
          why: >
            How @6me0wc5r's verbs meet the API, fixed before T5 code. The verbs are FACET verbs —
            grant and admit are signed acts, and which facet signs is the capacity the act is
            performed in (@3v6pr7st), so OwnFacet.grant(...) builds and signs the v2 IPEX grant
            exn carrying the ACDC and its TEL chain as nested CESR substreams (the fork's
            ipexing builders), OwnFacet.admit(grant=...) verifies a received grant END TO END and
            returns the signed admit, and OwnFacet.spurn(grant=...) returns the signed refusal.
            Every artifact is genus-pinned bytes the CALLER conveys — heti carries no mailbox, no
            Poster, no transport, exactly @8vhr5458's delegation shape; rejected wiring keripy's
            Exchanger/Mailboxing in, which would drag hio actors across the boundary @y3f6nk
            confines and buy a transport nobody asked for. admit is where verification lives:
            it runs the same registry judgment and gathering as verify_acdc (@5j6lwe52) PLUS
            presenter-binding — the grant's signature against the CURRENT key state of a.i
            (@8sgnrd8g) — so admitting IS verifying, and a grant that does not verify yields a
            named refusal and no admit; the caller who wants to refuse on policy spurns, which
            signs nothing about validity (@3pszqp keeps policy out). An untargeted ACDC in a
            grant binds to no presenter and admit says so by the verdict's shape (@8wgrc4ld).
            Tradeoff: heti's IPEX is offline-complete but transport-less — every deployment
            brings its own conveyance, which is the price @8vhr5458 already set for ceremonies.
          children:

            AdmitResult names the grant it admitted = decision:
              nid: 2lkvruwz
              why: >
                A verifier that binds a presentation to its own challenge needs three facts about
                the grant itself, as verified: its SAID, the AID it is addressed to (ri), and its
                message (a.m). The SEDI Summit's mail-in ballot clerk (imbu) is the first: the
                holder answers the clerk's signed request by granting with a message naming the
                request and its single-use nonce, the clerk's receipt names the grant by SAID, and
                the clerk must refuse a grant addressed to somebody else. admit already parses the
                exn and checks its signature against the sender's current keys, so AdmitResult now
                carries grant_said, recipient and message read from that same verified serder.
                message is None when the signed a.m is absent or not text, never "": a caller
                binding an exact message must be able to tell no message from an empty one.
                Rejected leaving each caller to re-parse the grant bytes with keripy: that is a
                second parser of a heti wire shape outside heti, which imbu already pays for once
                with a private import (imbu tick 2aba), and a caller parsing different bytes from
                the ones admitted is the gap a binding check exists to close. For the same verifier
                AdmitResult also names the credential's issuer and issuee as admit judged them, so
                a caller checking that the issuer is one it trusts and that the presenter is the
                issuee does not parse the credential either. A grant addressed to another AID is
                now refused early and by name (e.proof.grant.recipient.f), before any KEL is
                gathered: keripy's admit builder already refused to receipt one, but late, with a
                bare ValueError after the whole verification had run (heti tick 656a). Refusing a
                relayed grant is fail-closed, and since it never admitted before, no caller loses
                a success, only gets a named refusal sooner.
            heti computes a SAID over a plain JSON mapping for its callers = decision:
              nid: 5gp47zn5
              why: >
                The same verifier signs a presentation request that is not an ACDC: a small JSON
                object a wallet reads from a printed QR code. Naming it by a SAID lets the verifier
                sign one digest instead of agreeing a byte canonicalization of JSON with every
                wallet, and lets a receipt name the request the way it names everything else.
                imbu imports no keripy at all (@dmumkb's boundary, kept by its own tests), so
                computing a SAID there would mean either a second implementation of the SAID
                protocol or a new direct keripy dependency. heti.anchored.consume.saidify(sad,
                label="d") returns a copy with the label set to the Blake3-256 SAID that keripy's
                Saider computes over compact JSON in the mapping's own key order; a caller verifies
                a received mapping by comparing its label with saidify's. It refuses anything that
                would not round-trip through JSON exactly (a non-text key, NaN, bytes), since no
                receiver could recompute that SAID, and a top-level v, which keripy reads as a KERI
                version string (Codex on #27). It lives in consume
                because it needs no keys. Rejected issuing the request as a signed ACDC through
                issue_signed: it needs a schema and an issuee the request does not have, and its
                CESR attachments roughly double what a printed QR code must carry.
            The grant carries the whole TEL chain, and an issuer may present = decision:
              nid: 6kennwp9
              why: >
                Two sharpenings surfaced during T5 implementation (2026-08-15), decided at the
                worker's stop-and-report seam and recorded here before the code merged.
                THE WIRE SHAPE: the fork's ipexing.grant offers three artifact slots (acdc, iss,
                anc), and a revoked credential's chain is at least three events — a slot-shaped
                grant would present a revoked credential as MALFORMED rather than revoked, which
                dresses the honest refusal in the wrong code. heti's grant therefore keys a.acdc
                plus a.tel (the chain's SAIDs in order, one nested substream each), built with the
                fork's own exchange machinery, route and signing unchanged; a slot-shaped grant
                refuses naming the missing tel. @8ht325vx's own language — "the ACDC and its TEL
                chain" — already demanded the whole chain; this pins the mechanism.
                THE PRESENTER SET: @8sgnrd8g's rule read literally (signature against a.i's
                current keys) would refuse the issuance leg itself, where the ISSUER grants to
                the issuee. The rule as built: the sender must be the issuee OR the issuer, and
                the signature verifies against the SENDER's current key state — the issuer is
                self-evidently entitled to present what it issued, and every sender still pays
                the current-keys check that closes the superseded-key window. AdmitResult names
                the presenter; the AcdcVerdict inside it still carries no presenter field
                (@5j6lwe52's shape, preserved literally). Tradeoff: heti's grant wire shape is
                one deliberate step wider than the fork's example shape, recorded for the
                upstream conversation rather than hidden in it.
              children:
                heti's grant is the fork's own builder, widened by exactly one field = decision:
                  id: 9su7b26h
                  why: >-
                    THE PREMISE ABOVE EXPIRED, AND THE DIVERGENCE OUTLIVED IT. @6kennwp9 keys a.acdc plus a.tel because "the fork's ipexing.grant offers three artifact slots (acdc, iss, anc)" and a revoked chain is longer than three. Upstream 213faae8 (Keanu, 2026-08-20, "Refactor V2 IPEX thread semantics and message shapes") replaced those slots with grant(hab, recp, message, origin, artifacts=None, ..., attrs=None), where artifacts is an OPEN LIST appended as nests after origin -- and heti's own pin 1913269 (2026-08-28) already carries it. So since that bump heti has been hand-building an exn to work around a constraint its own dependency no longer has, and the docstring at ipex.py:17 has been stating the three-slot claim as present fact. What the divergence cost meanwhile was not theoretical: a stock v2 IPEX receiver REFUSES a heti grant, so heti's credentials could only ever be admitted by heti.

                    TWO NARROW THINGS BLOCKED THAT STOCK ADMIT, both measured against the pin rather than inferred. (1) IpexHandler.verify's grant branch requires a.o (ipexing.py:266) and compares nests[0] against it; heti's a section carried m, i, acdc and tel, and no o. (2) A flow-opening grant must carry a non-empty x (ipexing.py:290); heti called exchange() without xid, whose default is the empty string, so this failed independently of the first. The NESTS were already right -- heti builds [acdc] + [rip, *updates], which is origin plus artifacts verbatim -- and heti already used the fork's own _normalizeNestedStream and _sign, so nothing here was ever hand-rolled CESR. Calling ipexing.grant fixes both: it sets a.o from origin, and it mints its own xid when no prior agree is supplied.

                    THE PROPERTY heti KEEPS, AND WHY IT IS NOT PARANOIA. _sign covers serder.raw and nothing else (ipexing.py:172-186); the nests ride in the attachment section, uncovered by the signature. Stock binds the signature to the ZEROTH nest through a.o and the compare check -- and commits to nothing at all about artifacts[1:]. A stock grant conveying a multi-event chain therefore has an unsigned tail an intermediary can truncate or substitute, with both the signature and IpexHandler.verify still passing. a.tel closes exactly that hole by naming every artifact's SAID, _carried refuses on any mismatch before a single gather (I9), and heti goes on REQUIRING a.tel: a stock-shaped grant that carries no chain still refuses by name, which is the same refusal @6kennwp9 recorded and the row that proves the property is still load-bearing. This is a genuine defect in stock v2 IPEX rather than merely heti's reason, and it is written up for the upstream conversation rather than kept as a local quirk -- @6kennwp9's own commitment, honoured one turn later.

                    THE SHAPE IS MINIMAL DIVERGENCE: a becomes stock's {m, o} plus exactly one field, tel. Rejected keeping a.acdc alongside o and a.i alongside the top-level ri that exchange() already sets (Daniel chose against it, 2026-09-01): a second name for a fact the message already carries is a second source of truth, and heti would then owe a rule for what to do when the two disagree -- fail-closed work bought by nothing, since every reader can read the one stock field instead. Rejected the fully-additive shape for the same reason with more of it. One field of divergence is also exactly the shape of the upstream proposal, so what heti ships and what heti argues for are the same artifact. The cost is paid inside heti rather than on the wire: _carried reads a.o, grouping._described_grant reads a.o and ri, and MALFORMED_GRANT's hint names them.

                    THE ACCEPTED COST IS THAT GRANT SAIDs MOVE. Every grant heti has ever emitted is unreadable by the new admit and vice versa, which is why this is a wire-shaped decision owed its own node and its own gate rather than folded into a cleanup. Nothing is deployed and no fixture pins grant bytes, so the break costs test vectors and the demo transcript's byte counts, and nothing else. Two of those counts move the other way and say something: an admit and a spurn each grow by 44 bytes, because ipexing.admit and ipexing.spurn copy the prior grant's x forward and heti's grants had never carried one. Receipts now name the flow they answer, which is what the v2 IPEX thread semantics are for -- gained by adopting the fork's builder rather than decided here. What heti gains beyond interop is that grant now calls the fork's builder the way admit and spurn already do, which is @4zqk7d's rule against a second implementation of event construction applied to the one verb that had been exempt. The group path inherits it for free: grouping.propose_grant builds through ipex.grant, so there is no parallel shape to keep in step.

                  children:
                    heti's grant carries its chain past upstream's node-only grant = decision:
                      nid: 2ezf0mns
                      why: >-
                        UPSTREAM #1643 (KeaxD/auth-ipex, merged 2026-09-08 as 36e88f29) REMOVED THE PREMISE @9su7b26h STOOD ON. ipexing.grant now runs every artifact through _normalizeNodeStream, which raises "IPEX node nests must carry disclosed ACDC nodes" for anything that is not an acm/ace/act/acg body, so a rip, bup or upd can no longer ride as an artifact at all. a.o became a one-item list, the single-DAG wire shape. And IpexHandler.verify changed what a grant is: every nest must be a disclosed ACDC node reachable from a.o[0] through edge SAIDs, the DAG must be closed, and a node carrying rd must bring exactly one blinded-state proof on its own nest (bsqs/bsss) while the TEL itself is expected to be in the verifier's local Regery already, learned out of band. Measured on the M0 substrate (bakobo/keripy sedi-substrate: heti's pin 698cc439 + upstream ec307cd7 + #1576): 90 of heti's 91 failures were that ValueError, raised from grant, and the 91st was a test building a stock apply without the dp modifier #1643 made mandatory. R1 found the same cause behind all 7 of imbu's.


                        heti KEEPS THE CHAIN IN THE GRANT, and keeps a.tel. @6kennwp9's reason still holds and upstream's model does not answer it: a grant that carries its own evidence is admitted offline, with nothing but the bytes and a KEL gather, and upstream's model requires the receiver to have fetched the TEL from somewhere first. heti has no such somewhere; its registries are published by conveyance. So heti builds the grant from the same parts ipexing.grant is built from, exactly as grouping's joint grant already does: exchange() with the flow-opening x minted the way ipexing.grant mints it, _normalizeNodeStream for the origin, _normalizeNestedStream for each chain event, _sign for the signature. What heti adopts from #1643 is every field the two shapes share: a.o is now the one-item list, and _carried refuses the old bare-string form, since nothing is deployed and accepting both would be a second name for one fact (@9su7b26h's own objection). a.tel still names every chain nest, which is still the only thing that binds them to the signature: #1643's DAG closure binds the node nests through edge SAIDs, but it never sees a TEL nest.


                        THE COST IS STOCK INTEROP, AND IT IS NOT RECOVERABLE BY ANY SHAPE heti COULD CHOOSE ON ITS OWN. @9su7b26h bought stock admit of a heti grant (row I11). Under #1643 a stock handler refuses a heti grant on two independent counts: the chain nests are not ACDC nodes, and heti's registries record state with upd, so an rd-bearing heti credential has no blinded-state proof to attach. Dropping the chain would not fix the second, and switching heti to bup is R4's work (H6), not a port. So I11 inverts: it now pins that a stock handler refuses, and on which ground, and fails the day either ground moves. Tick 5gic asked to be told when upstream closed the unsigned-tail gap; for node nests it has, by closure, and a.tel stays for the nests it does not cover.


                        Rejected carrying the chain out of band, upstream's model, because it takes offline admit away and heti has no observer to fetch from. Rejected appending the chain after the exn as separate top-level messages: the stock handler would accept the exn and ignore the tail, which reads as interop, but a stock receiver still cannot verify an upd-backed credential, and a.tel would still be needed to bind the tail. Revisit when heti's registries move to bup (R4 H6); then a heti grant could carry the blinded-state proof stock demands, and the question becomes whether the chain rides at all.

                      children:
                        heti builds its admit from the parts ipexing.admit is made of = decision:
                          nid: 2m3mrq04
                          why: >-
                            Decided in the ec5aa121 port (@7l4vz4t7). Upstream ipexing.admit now raises 'Admit requires a locally accepted Grant and its disclosed credentials' unless the grant sits in db.exns, put there by keripy's own IpexHandler, and an AuxiliaryHandler hung on hab.kvy.queryHandler vets each disclosed registry. A stock handler refuses every heti grant (I11, the cost this node's parent accepted), so heti cannot meet that precondition by honest means. The admit is therefore built the way heti's grant already is: exchange() and _sign, with the builder's own recipe copied exactly. The receiver is the grant's sender, the flow id is the grant's SAID when it opened its flow as a xip and its x otherwise, the prior is the grant, and a.ax is carried forward when the grant asked for an anchor. One function, ipex.admit_body, builds the body for the online admit, the offline admit and an external signer, so the three cannot drift. WHAT STANDS IN FOR THE PRECONDITION. Upstream joins its handler's verification to the admit through a record in db.exns; heti joins them by verifying and answering the same parsed grant in one call. By the time heti builds an admit it has checked the grant's signatures against the sender's current key state, matched every nest to the SAIDs the grant signs, run the registry judgment (a revoked credential refuses, I4) and presenter binding. The builder also refuses an issuance, the issuer granting to its own issuee, whose registry shows any state but issued, and heti's judgment refuses only revoked (@3pszqp, tick 2lbg), so heti now makes that check itself, online and offline (ISSUANCE_NOT_ISSUED). Following the builder there is not a new policy: it is the rule heti would have inherited had it kept calling the builder. A presentation is untouched, and still surfaces whatever state the chain verifies to. A first draft left the rule out as an inherited gap; codex's hostile pass found it, and two more models (gpt and glm) rejected deferring it, because a port that replaces the builder owns what the builder checked. Rejected writing the grant into db.exns, and the nests where loadParsedNestedSubstreams reads them, to satisfy the check: that forges keripy's record of what its own verifier accepted. Rejected routing heti's grants through keripy's Exchanger as well as heti's verifier: it refuses them, and passing it would need heti's grant to drop a.tel, which @2ezf0mns keeps for a stated reason. Tradeoff: @4zqk7d's rule against a second implementation of event construction now has two exempt verbs, grant and admit, built from the same parts; if upstream changes the admit recipe heti does not follow automatically, and test_a_grant_must_parse_before_anything_else no longer exercises keripy's admit builder at all.
            A group signs a grant by collecting attachments on one fixed message = decision:
              nid: 7hdrt8ng
              why: >-
                Tick 2qbd: GroupFacet.sign returns ONE member's indexed signature, typed as the same bytes a single-signature facet returns, and nothing about it says so. Only the TUI refuses (commands.py _granting_facet raises GROUP_SIGNING_UNBUILT for grant, admit and spurn); a library caller gets the lie. Measured 2026-08-19 that the consume half already refuses such a signature — resolve._check_signature runs Tholder(sith=key_state.threshold).satisfy, so one of two never passes — so the defect is not that a bad signature is accepted anywhere, it is that heti hands a caller something that satisfies no verifier while its type promises otherwise. NARROWED BY DANIEL 2026-08-19 TO CREDENTIALS. Not a general sign-any-payload ceremony: group signing exists so a CREDENTIAL can leave the group, which means the IPEX grant and nothing else. Signing arbitrary bytes as a group stays unbuilt, and GroupFacet.sign refuses by name rather than going on returning a partial signature — the rule-of-three answer, since grant is the only named consumer. admit and spurn for a group stay refused as they are today; a group receiving a credential has no consumer either. THE ARTIFACT THAT CIRCULATES IS AN ATTACHMENT ON A GRANT, NOT A GRANT MESSAGE PER MEMBER (Daniel, 2026-08-19). The exn body is built once by the proposer and adopted VERBATIM by every joiner, and what grows as copies circulate is the transferable indexed signature group over the group's own AID. This is the only shape that can work, because exchange() stamps a dt: two members independently building a grant over the same credential derive different bodies, so the symmetry @7eqlgph8 gets from a group identifier being a pure function of its configuration is unavailable here. Adopting is safe for _derived_issuance's reason with a different binding: there the anchor's seal pins what was carried, here what a member signs IS the bytes review showed them, so there is nothing between the consent and the commitment. FOUR MEASUREMENTS THE DESIGN RESTS ON, taken against the pinned fork 2026-08-19 rather than assumed. (1) ipexing._sign(hab=<GroupHab>) already produces a tsg whose PREFIXER IS THE GROUP'S AID with the signing member at its own index — alice at 0, bob at 1 — because it builds tsgs from hab.kever.prefixer and hab.sign(indexed=True). So the proposer's own artifact is already the right shape and propose is nearly free. (2) Concatenating two members' attachments onto one body DOES NOT PARSE. Merging is keripy's own eventing.messagize(serder=exn, tsgs=[(prefixer, seqner, saider, all_sigers)], nests=..., framed=False, gvrsn=Vrsn_2_0), which is what _sign itself calls — so heti hand-rolls no CESR. (3) The merged pair round-trips: the body comes back byte-identical, the nested substreams survive, and the indices read [0, 1]. (4) The merged pair satisfies the group's 2-of-2 through resolve._check_signature and a lone one is refused. WHETHER ENOUGH SIGNATURES ARRIVED IS ASKED OF THE CONSUME HALF, NOT OF A STORE. Every other rite asks landed of the store, because keripy accepts the event and the store is then the truth; a detached signature set has no store and never will, so the honest question is the one a stranger will ask — resolve._check_signature against the group's current key state, which is literally what ipex.admit._demand_currently_signed already does at the receiving end. heti therefore never calls a signature set complete except by the test the recipient applies. Rejected counting artifacts folded, which is the arithmetic every other part of this ceremony refuses to do. THE GRANT IS A FIFTH RITE RATHER THAN A SECOND CEREMONY. review, join and assemble dispatch on the route the artifact carries so that a person handed a file does not have to know what is in it, and a grant ceremony in a module of its own would force the TUI to sniff the route and pick between two implementations — which is RITES again, less honestly. So RITES gains an entry keyed on /ipex/grant, and Rite gains two hooks it has not needed before: one for recovering what is signed, because _open assumes nests[0] is a signed KEL event and a grant's first nest is the ACDC; and one for folding, because folding a peer's copy means collecting sigers rather than parsing into keripy's escrow. The module docstring predicted the fold hook would be forced by the TEL tranche and it was not; a detached signature is what forces it, and both the prediction and the correction stay in the text. Tradeoff: assemble must put the finished grant somewhere, since it is the only ceremony whose output is an artifact for somebody OUTSIDE the group, so multisig assemble grows an --out path that is meaningless for the other four kinds and refused by name there. Rejected making join accumulate so that the last joined file simply IS the grant, which would leave a person holding several files and no way to tell which one to send. THIS IS NOT HOW A GROUP ISSUES AN ACDC, and the two must not be read as one mechanism (Daniel, 2026-08-19). Group issuance signs nothing about the credential at all: the only thing any member signs on that path is the group's ANCHORING INTERACTION EVENT, an ordinary KEL event under the group's own AID (grouping._anchored), whose seal pins the upd's digest. The ACDC and the registry events are unsigned by anybody — the pinned fork's Rever calls v2 registry events 'unsigned, anchor-authenticated' — so a jointly issued credential's authority comes from a commitment landing in the group's key history, and a verifier establishes it by walking that history. A grant has no key history to land in: it is an exn that exists only in flight between two parties, so a signature carried ON THE MESSAGE is the only thing that can bind it to the group. Collecting attachments is therefore an answer to 'a message nobody anchors has nowhere else to put its authority', and never a general theory of how a group commits to anything. What the two share is CONVEYANCE and nothing else: the grant's nested substreams carry the ACDC and TEL bytes that issuance produced and @8qjtuw68 retains. So the two new Rite hooks carry defaults that leave the four existing rites byte-identical, the issuance rite keeps its own derived, landed and yielded untouched, and landed for an issuance goes on asking the STORE whether the anchor reached the key history and the TEL event drained out of escrow. Only the grant asks the consume half about signatures. tests/produce/test_group_registry.py is the oracle for that separation: if the widening changed issuance at all, those rows fail. CORRECTED 2026-08-20, BEFORE ANY OF THIS SHIPPED. The paragraph above says GroupFacet.sign refuses by name, and building it that way was wrong — the suite refuted it within the hour and the claim is left standing rather than edited away, because a reader finding the code disagreeing with a node deserves to see both (the courtesy @9m5urzxh extended one node up). G17 in tests/produce/test_grouping.py has BOTH members sign one payload with their own group facets, gathers the group's key history from the witnesses, and has a keystore-free consumer accept the pair against the declared threshold while refusing one alone; the two departure rows rest on the same capability. SIGNING AS A GROUP THEREFORE WORKS, and four rows say so. What tick 2qbd actually names is narrower than 'signing is unbuilt': a SINGLE call returns a partial signature whose type does not say it is partial. Closing that means changing what a published method returns, which is a wire-shaped decision owed its own node, and breaking a working capability is not what narrowing a commission means. So only grant refuses at the library seam, and it refuses by RELOCATING to propose_grant, which is the one case where a ceremony exists to name. sign, admit and spurn are untouched; the TUI goes on refusing all three at the screen, and the residue stays on the tick. The reasoning that produced the error is worth naming too: the refusal was inferred from a recommendation Daniel never endorsed, carried forward through a narrowing that was about what to BUILD rather than what to withdraw, and it survived until a test that had pinned the property for months objected.
            Accepting partial evidence means holding an exn that nothing orders = tension:
              nid: 5mz3z05e
              opened-by: dh
              with: (The courier is a transport adapter, and every act is a call the caller made@2lgh9zx2)
              nature: >-
                @8ht325vx made every IPEX verb a function over bytes the caller carries, and @2lgh9zx2 made the courier a thing that runs nothing between calls, guarded three ways in test_courier.py because a negative invariant guarded one way rots. Against that, admit demands the sender's signatures satisfy the threshold inside ONE call out of ONE artifact (ipex._demand_currently_signed), so a group whose members sign on separate devices cannot present at all unless somebody assembles their endorsements before anything is sent. Daniel called that demand probably wrong on 2026-09-01 and chose to accept partial evidence on 2026-09-02 (tick 4nfp). Accepting it means heti holds a grant across calls and waits, which is the shape both decisions above were written to avoid.


                THE CONFLICT IS NARROWER THAN IT LOOKS, and naming why is the point of recording it rather than just resolving it. heti ALREADY holds partial evidence across calls for key events: grouping._fold lets keripy tally controller signatures under (pre, said) and promote the event at threshold, and pending.py is a read model over exactly those escrows. It ALREADY emits partial artifacts: _assembled_grant merges what endorsements it has onto one exn and returns JointGrant either way, with complete saying whether a recipient would take it. So neither state between calls nor an incomplete artifact is new, and the version of this tension that says "heti must stay stateless" is not true of heti today.


                What is new is holding a partially signed EXN, and that is the one case with no self-ordering to protect it. A key event carries a sequence number, a prior digest and first-seen order; an exn carries none, which is the stated reason KRAM exists (keripy#934). So the question is not whether heti may keep state. It is whether heti may keep state that needs replay protection it does not have, and the answer is that it may once it has that protection, which is what the child decides.
              children:
                admit escrows a grant short of its threshold and accumulates onto it = decision:
                  nid: 029hw48g
                  why: >-
                    Resolves @5mz3z05e. admit stops demanding a threshold inside one call: a grant whose sender has not yet met its threshold is escrowed, later deliveries of the same message accumulate onto it, and the credential is judged and receipted only when the threshold is met.


                    REPLAY PROTECTION COMES FROM keripy'S Kramer, NOT FROM A SECOND IMPLEMENTATION. It already has the tables for exactly this job -- kramPMKM for the held message, kramPMKS for accumulated signatures, kramPMSK for the sender's key state -- and it drops the escrow if the sender rotates mid-collection. Writing heti's own monotonic cache was rejected: it would be a second implementation of a mechanism whose specification is still moving (kram.md is at v0.7.6 and implementation-directive), and heti would own the divergence forever. The cost of the choice is that heti now depends on KRAM being correct, and it was not: two defects had to be fixed upstream first, WebOfTrust/keripy#1658 and #1661, both found by driving a real heti grant through it (tick 6blg).


                    NOTHING RUNS BETWEEN CALLS, STILL. Kramer ships a Pruner, an hio Doer on a one-second period, and adopting it would put a background loop inside a library that has refused one since @8vhr5458. Rejected. The Doer's whole body is a clock read and two calls to _pruneMessages and _pruneExchanges, so heti calls those itself on the calls that already touch the escrow, and exposes a prune verb a consuming application can drive on whatever schedule it owns. Pruning late is safe in the direction that matters: the whitepaper is explicit that monotonicity is what defeats replay and the window only bounds memory, so an unpruned entry refuses more rather than less. Rejected also a strategy switch letting an app choose background-versus-on-call, because the two differ only in when disk is reclaimed, and a knob nobody can choose between on evidence is one that should not exist -- it would also make the three guards on "nothing runs between calls" conditional, which is how a negative invariant rots.


                    THE RETENTION WINDOW IS THE CALLER'S, AT TWO LEVELS. A Lockbox takes a retention default that every operation inherits, and admit takes a per-call override, which is the shape witnesses already have (a config the lockbox copies, plus --witness per command) and the shape every bound on the courier already has. The default is two hours, taken from the KRAM whitepaper's own long lag rather than invented, because that is the number sized for people signing on separate devices. heti maps it onto the cache type's ll and pll; a receiver's window is a security parameter and the caller owns it.


                    A HELD GRANT IS RETURNED, NOT RAISED. admit answers with HeldGrant -- the SAID, which endorsements have accumulated, and when the escrow lapses -- rather than raising, because falling short is the normal outcome of a multi-step ceremony and raising would make the normal path an exception path. That is @8vhr5458's ruling for a delegated facet minting unapproved, and JointGrant's shape on the sending side, mirrored on the receiving one. It is a separate type from AdmitResult rather than an AdmitResult with everything optional, because a held grant genuinely cannot answer what AdmitResult promises: no verdict has been computed, no presenter proven, no receipt signed.


                    THE ORDER OF CHECKS CHANGES, AND THE CHEAP ONES MOVE FIRST. Substream integrity (_carried) still runs before anything, since it is local and stops a malformed artifact reaching the escrow. Then Kramer, which verifies signatures against current key state and enforces timeliness before it stores anything, so only artifacts genuinely signed by the claimed sender accumulate. The whole verify_acdc judgment and the presenter binding run only when the threshold is met, which is the first moment a receipt could be signed. Today's order runs the expensive gathering on every delivery; under accumulation that would mean paying it once per member.


                    ONE PROPERTY MUST NOT BE LOST IN THE HANDOVER. @8sgnrd8g had heti ignore the establishment event a signer names and check against key state gathered under the caller's recency, closing upstream-ledger 5lnt. Kramer reads db.kevers, which is whatever this lockbox happens to hold, so handing the check to it would silently drop the freshness discipline. heti therefore gathers under the caller's recency before Kramer sees the message, exactly as it does now. With #1658 fixed, Kramer requires the named couple to equal lastEst and verifies against current verfers, so the two checks now agree -- but they agree because heti keeps doing its half, not because Kramer does it.
            OwnFacet.exchange signs an arbitrary exn, and grant takes prior= = decision:
              nid: 27crntey
              why: >-
                imbu answers as the State's agent on the Overture Protocol (imbu @6egr3vc9, approved Q-PW50 2026-10-20) and holds no keripy import (imbu @n7k4qx), so every exn it sends has to be built and signed here. Two verbs were missing (petitioner survey, imbu-donation drafts/petitioner-heti-verbs.md). EXCHANGE: OwnFacet.exchange(route=, recipient=, attributes=, nests=(), prior=None, stamp=None) builds a KERI v2 exn with i = this facet, ri = recipient, the caller's route and attributes, dt now unless stamped, x and q empty and p empty unless prior names a SAID, signs it with the facet's current keys as a transferable indexed signature group naming the latest establishment event, and returns Exchange(said, wire). It is a facet verb for @8ht325vx's reason: which facet signs is the capacity the act is performed in, and heti carries no transport, so the bytes are the caller's to convey. THE WIRE IS OVERTURE'S FRAMING, NOT THE GRANT'S: one message + attachments group (-B) enclosing a JSON body in a non-native body group (-H) and then its attachments, genus-pinned like every heti artifact (Overture spec 4.3). The grant keeps its own top-level shape, because changing it would move a wire @2ezf0mns already prices. NESTS RIDE THE WAY THE GRANT CARRIES ITS CHAIN, through keripy's _normalizeNestedStream, so a signed message already framed as a group passes through unchanged and a body with attachments is wrapped; a heti artifact's genus pin is stripped first, so a grant or another exchange can be nested as returned. heti does NOT check that the body commits to each nest. Overture commits a credential chain by its leaf alone, whose edges commit to the rest, so a rule demanding every nest's SAID in the body would refuse a conforming batch; what an uncommitted nest carries is no claim by the sender, and saying so is the caller's protocol's job. Only x and q stay fixed empty, rejected as parameters until a caller needs them: Overture forbids both, and a parameter nobody sets is surface nobody tests. BOUNDED BEFORE PARSED: the nests' total size against the same envelope the grant uses, the body against what one v2 message can carry, the result against the envelope again; each refusal coded. A GROUP REFUSES, as sign_request does (GROUP_SINGLE_SIGNATURE): one member's signature on an exn is the partial artifact tick 2qbd names, typed as finished. PRIOR ON THE GRANT: OwnFacet.grant(prior=) sets the grant exn's p to a SAID, because Overture 8.1 has the grant that answers an issuance overture point at the batch that carried it; default None leaves p empty exactly as before. Both verbs validate prior as a qb64 digest before signing, so a typo cannot be signed into a non-repudiable message. GroupGrant (propose_grant) does not take prior yet; a group State would need it, recorded on tick 7pad rather than built speculatively. A route under /ipex/ is refused by name: the grant, admit and spurn verbs are the only doors to those, because they carry the checks (a.tel, misaddressing, the negotiation deferral) a bare exn would skip. Tradeoff: heti gains a general signing verb whose route is otherwise the caller's choice, so heti signs any other exn its holder asks for. Accepted because the facet's holder can already sign arbitrary bytes with OwnFacet.sign, so no new authority is created, only a correct frame around one it already had. Hardened 2026-10-20 after codex's hostile pass on heti#64 (ticks 3o65, 5kue, 3x6z, 353e): every key in attributes, at any depth, must be a str, because JSON keys are strings and json.dumps would fold 1 and "1" into one key a peer cannot parse; an unframed nest's tail, which keripy's normalizer takes as its attachments, must be whole CESR v2 groups, walked by their own counts, so stray bytes or a second message cannot ride inside the frame unread; the stamp counts toward the body estimate, since it is signed into the body; and an empty nest is refused as it is read, since it adds nothing to the byte bound that otherwise limits how many nests a call reads. REJECTED capping the nest count at a number: refusing an empty nest makes the existing byte bound a count bound, and any fixed count would be a second limit to keep in step with the first. That bound still let a call buffer some 33 million one-byte nests before parsing any (tick 4hlx, hostile pass on heti#67), so each nest is now parsed as soon as it is read and the first malformed one ends the read; the nest that crosses the byte bound is still refused before it is parsed. Attributes are capped at 64 levels of nesting (heti#65's fix-diff pass): keripy's builder recurses in Python and fails uncoded somewhere past 450 levels, where exactly depending on the recursion limit and how deep the caller already is, so heti refuses well short of any point that moves. 64 is far beyond anything an Overture receipt or status report nests. The depth is counted in the same walk that checks every key is a plain str, after json.dumps has refused a circular value, so the walk always ends.
              children:
                A nest is carried as what keripy read, re-emitted, never as the bytes given = decision:
                  nid: 3ml9qhpc
                  why: >-
                    Tick 6h6z, found by codex on heti#65 and declined there as a design change. keripy's parser does not read every byte of a nest, and heti cannot tell from the parse alone. Two paths drop content without error, both in keri/core/parsing.py msgParsator: an AttachmentGroup met inside an attachment section is flushed as 'invalid here' by its declared size, contents unread; and inside a BodyWithAttachmentGroup whose attachments are not enclosed, the loop ends at a genus code, a generic group or a message and abandons the rest of the copied substream. So a nest of body, -KAA, then a -C group holding a whole second message passes the doms==1 check and #65's tail walk, framed or unframed (reproduced 2026-10-25), and heti signs an exchange that carries bytes no KERI parser reads, which a peer reading with a different parser may read differently. DECISION: after parsing a nest, heti rebuilds it from the parse with keripy's own messagize (signatures, signature groups, receipts and nested messages, recursively; a message with no attachments in the empty-group form keripy's normalizer gives it) and carries that, not the bytes it was given, so content keripy did not read cannot travel by construction, whatever keripy's skip rules are now or become. A nest whose parse holds an attachment kind messagize cannot emit (first-seen couples, seal sources, typed digests, blinded or bound state, typed media, ESSR, pathed data) is refused with MALFORMED_NEST naming the kind, since re-emitting it without that part would change what it says; heti's own artifacts carry none (exn signature groups, nested messages, ACDC nodes and registry events with no attachments). A parse that recurses past the interpreter's limit on deeply nested groups is refused as MALFORMED_NEST rather than escaping as RecursionError. The cheap refusals #65 added (stray tail bytes, a second bare message, a truncated frame) stay, because a refusal tells the caller something is wrong where silent dropping does not. REJECTED byte equality between the rebuilt nest and the given one: measured, it refuses heti's own grants, because ipexing._sign encloses a grant's attachments in a -C group and messagize(nested=True) does not, and both are valid. Making it work means choosing the enclosure per level to match the input, which needs each nested message's own byte span, which keripy's parse does not return. REJECTED a recursive validator over the codes heti signs with: it is a second CESR parser beside keripy's and would drift from it. REJECTED mirroring keripy's two skip paths as refusals: it couples heti to parser internals that change without notice, and misses whatever path is added next. Tradeoff: the bytes heti carries for a nest can differ from the bytes the caller passed, in framing only (an enclosing -C group may go). Every signature covers a message body, never the framing of its attachments, so all signatures still verify, and a nest's SAID is unchanged; a caller hashing a nest's raw bytes rather than citing its SAID would see a different hash, and Overture commits nests by SAID. The size bound is applied to the bytes carried.
        A schema is known or merely pointed at, and the pointer is what makes the difference = decision:
          nid: 7xfg5kqq
          why: >-
            The wallet features ask for schemas 'fully known' versus 'partly known', and the naive reading — a SAID seen in something heti refused — is very nearly vacuous here: verify_acdc refuses an ACDC whose schema is unknown, so nothing is retained from which a bare SAID could be harvested, and heti keeps no record of a refusal. The state that is real is the one vlei-qvi's durls describes: a SAID together with an OOBI that would fetch it, held before anybody has fetched it. So a schema is KNOWN when its bytes are in the store and their SAID reproduces (learn_schema's existing rule, unchanged), and POINTED AT when the lockbox holds an OOBI for a SAID it has not resolved. Resolution moves a schema from the second state to the first and is the only way to reach the first, which keeps immutability intact: a schema is still never updated, only learned. Rejected inventing a partly-known state out of encounters, which would require heti to remember what it refused — memory Daniel deferred and which would make the refusal path accumulate state. Rejected auto-resolving a pointer on first use, because fetching is a network act with a timing signal and belongs to a verb a person or caller chose to run.
          children:
            Schema pointers are plural and live in keripy's OOBI store, because the environment has no room for another = decision:
              nid: 3nhf0w68
              why: >-
                Discovered while building, not chosen, and recorded because a later reader will otherwise read a workaround as a preference. heti wanted its own named sub-database for schema pointers and cannot have one: the Habery environment is already at MaxNamedDBs, and opening another raises MDB_DBS_FULL. keripy's db.oobis is the right home rather than a merely available one — it is keyed by URL and already carries a said field that exists for exactly this case, a data OOBI naming a SAID — and it is safe here because heti runs no Oobiery, so nothing else writes to it. A record without a said is passed over. THE POINTER SET IS THEREFORE PLURAL, since the store is keyed by URL: one SAID may be pointed at by several addresses, and resolution walks them in order. Only a SILENT host advances the walk; a host that answers with the wrong schema stops it, because serving a different schema than the pointer named is evidence about that host rather than a reason to try the next one. This mirrors Facet.oobis, so a person meets one idea of what a pointer set is. If the environment ever gains room, moving the pointers is a migration and not a redesign: nothing outside the lockbox knows where they live.
            A newcomer learns a schema's shape from a checked-in example that CI runs, not from a builder = decision:
              nid: 547d7v4e
              why: >-
                The 2026-10-09 newcomer trial had to read src/heti/demo/run.py to learn what an ACDC schema looks like: $id empty before SAIDifying, and an attribute block carrying d, i and dt. No document showed one, so issuing a first credential required KERI-internals knowledge. A non-Claude reviewer argued that a schema builder is a product decision of its own, needing a stated scope of JSON Schema constructs and ACDC versions, and that one example would remove the blocker without creating that API. So heti ships one minimal example schema as a file, a documented path from its unsaidified form through heti.anchored.consume.saidify to a SAID, and a test that runs exactly the steps the document shows, so the example cannot rot. Rejected a from_attributes builder for now: it hides the parts of a schema a newcomer can get unrecoverably wrong, since a schema's SAID becomes part of every credential issued under it. Revisit when a consumer needs to author schemas programmatically. Tradeoff: a developer still writes JSON Schema by hand, starting from a copy. Approved by Daniel Hardman 2026-10-09 (Q-AXSR) on a branch that never merged, and re-approved for this repo on 2026-12-11 (Q-RY73).
        Retention keeps evidence, never verdicts, and only for what a facet holds or issued = decision:
          nid: 368skmjs
          why: >-
            Tick 442f asked for this and named the hard part: retention is state, and state has a lifecycle. Four rulings. FIRST, WHAT IS KEPT IS EVIDENCE — the ACDC bytes and the TEL chain that came with them — AND NEVER A VERDICT. heti always verifies and never returns a verdict it did not compute (@lg5q7y); a verdict is a judgment at an instant, and Z2 proved a revocation reaches a party the issuer never spoke to, so a stored verdict would be stale truth rendered with the confidence of fresh. Listing shows what is held; asking whether it is good re-verifies. SECOND, BYTES ARE KEPT FOR WHAT WAS ISSUED TOO, not just what was admitted, because a TEL carries the SAID and not the attributes: an issuer who kept nothing cannot say what it issued, cannot present it again, and cannot answer a holder who lost it. The registry proves that an issuance happened; only the bytes say what it said. THIRD, RETENTION IS FACET-AFFINE. Credentials have affinity for a facet, and an enumeration that crossed facets would be exactly the correlation handle isolation exists to deny (@3v6pr7st); so a facet lists its own and can never be asked for another's. FOURTH, FORGETTING IS LOCAL AND IS NOT REVOCATION. A person may delete a retained credential, and deleting an issuance record does not revoke it — revocation is an act in a TEL that the world can see, deletion is this lockbox ceasing to remember. Any surface that offers both must say which it is doing. Retention happens at admit and at issue, the two acts where a party takes something up or emits it; verify_acdc stays memoryless, judging supplied evidence and forgetting, because a verifier that accumulated a store would become the presentation log the next decision refuses. Deferred by Daniel 2026-08-16: credentials merely PRESENTED to me, and spurned ones. The first is deferred rather than refused, and the reason to be careful is that a verifier's log of presentations received is a correlation store aimed at other people rather than a record of one's own affairs.
          children:
            Revoking renews the retained chain, because that is more evidence about one's own act = decision:
              nid: 7rq9hqn7
              why: >-
                Surfaced while building retention and settled here rather than left implicit. When an issuer revokes a credential it still keeps, the retained TEL chain is grown to include the revocation. That does not contradict the parent rule that retention keeps evidence and never verdicts: a revocation event is evidence, produced by this very facet, about an act it just performed — the store gains bytes, not a judgment. It is also the only way an issuer's own recheck can be honest, since re-verifying against a chain that stops before the revocation would have the issuer told its own credential still stands. It resurrects nothing: a credential already forgotten is not brought back, because renewal touches what is retained and creates nothing. The holder's copy is deliberately NOT reached — nobody conveyed the grown chain to them, so their recheck still reads issued until somebody does, which is @3t2th0fp's window showing through exactly where the spec says it lives. A surface that hid that difference would be claiming a reach heti does not have.
            A group's credential is retained under the group's identifier, in every member's own lockbox = decision:
              nid: 8qjtuw68
              why: >-
                Tick 24mh: a credential a group issues was retained NOWHERE. Registry.issue retains for the single-signature path (Registry._retained), and the ceremony's _yielded_issuance built an Issuance and kept nothing — so after a joint issuance completed, credentials --issued was empty at every member and the assemble screen could only render the credential from the ARTIFACT in hand. @368skmjs's third ruling, that retention is facet-affine because the key space opens with the facet's own AID, did not say which AID that is when several people hold the facet, and that is the question this answers. THERE IS NO GROUP LOCKBOX, which is the fact the question rests on. A group is a hab inside EACH member's own lockbox — join refuses when the group is not in the member's own habs, which is exactly why both members must assemble — and retention is keyed (aid, role, said) WITHIN ONE LOCKBOX. So the choice is which AID to file under inside a member's own store: the GROUP's, or that member's PERSONAL one. FILED UNDER THE GROUP'S AID (Daniel, 2026-08-19). The group is who issued it, so 'use <the group>' then credentials --issued shows it at either member's terminal, which is where a person looks for what an identifier issued. Rejected filing under the member's personal AID, which would put a group's credential into a listing that facet isolation exists to keep separate (@3v6pr7st), and would make one credential appear as Alice's own issuance at Alice's terminal and as Bob's at Bob's. Each member ends up with their own copy under the shared identifier, and the two copies can diverge if one member forgets — which is already true of everything else, since forgetting is local (@368skmjs's fourth ruling). RETAINED ONLY ONCE THE ACT HAS LANDED. assemble hands back through 'yielded' on three paths — signatures short of the threshold, a delegated group still owing its delegator's seal, and success — and only the last of them is an issuance. Retaining on the others would put a credential in credentials --issued that the group has not committed to, and would retain a chain that does not attest it, since Registry.chain() returns only settled events. The question is asked of the store rather than of how many artifacts were folded, which is 'landed''s own discipline one artifact along. Rejected widening Rite.yielded to take a landed flag, which would put the answer in the caller's hand and make all five rites satisfy a question one of them asks. REVOKING RENEWS THE GROUP'S COPY, for @7rq9hqn7's reason unchanged: a joint revocation is more evidence about a credential the group already holds, so the chain it grew from is replaced, and a member who has forgotten its copy stays forgotten. Tradeoff: two members hold two copies of one credential under one identifier and nothing reconciles them, so credentials --issued under a group answers 'what this lockbox kept' and never 'what the group issued'. Only the registry answers the second question, which is @368skmjs's first ruling — evidence is kept, a verdict never is — holding one artifact along.
        The credential life reaches a person at a terminal, and refuses what it cannot do alone = decision:
          nid: 9fnfvyhh
          why: >-
            docs/tui-design.md section 5 committed to a credential-life command surface — issue, admit, spurn, grant, revoke, registry create — and COMMANDS contained none of it while the library half shipped whole (@7wd9j4m4 registries, @8ht325vx IPEX, @5j6lwe52 verify_acdc, @368skmjs retention). Recorded now because the gap was nothing anybody decided to defer: the requirement was adjudicated, written in enforceable detail, and silently not built, which is the failure this methodology names adjudicated-requirement-never-implemented. SEVEN VERBS, every one a thin call over the shipped surface — registries, registry create, issue, grant, admit, spurn, revoke — because nothing a screen does may be reachable only through it (@33ccysjl). ISSUE IS A WIZARD OVER THE SCHEMA, not a flag list: the schema is the only thing that knows what fields a credential has, a person cannot type a nested attribute block on one line, and AIDs complete from contacts because a person knows a counterparty by alias and not by prefix. Rejected an attributes file as the only door, which would make the commonest act require a text editor; rejected adding one beside the wizard, since the library already takes a mapping and a caller who wants a file has the library. A REGISTRY IS NAMED WHEN THERE IS A CHOICE. issue refuses when the acting identifier owns no registry, naming registry create, and refuses when it owns several, listing them; registries exists so that refusal is actionable rather than a dead end. heti never defaults a capacity (@3v6pr7st) and a registry is a capacity of the same kind, since the credential's whole chain of evidence hangs off which one it was issued in. WHAT CANNOT BE DONE ALONE IS REFUSED BY NAME. Where the acting identifier is a multisig, issue, registry create and revoke refuse and name the multisig ceremony rather than acting or dispatching. Rejected dispatching on the identifier's kind, which would let one verb quietly become a ceremony that needs other people — precisely the fact @2u7yextt ruled the screens must make visible. The refusal is correct whether or not the ceremony it names exists yet, which is what lets it land ahead of that work rather than waiting on it. THE RECEIPT IS OFFERED, NEVER DISCARDED. admit and spurn produce a signed, non-repudiable exn; the screen writes it on --receipt and says plainly that heti has no verb that consumes one yet. Rejected dropping it, which would destroy evidence the library produces deliberately (@8ht325vx's bytes-are-the-artifact shape); rejected requiring the argument, which would be ceremony with no payoff while nothing here reads one back. REVOKING REACHES NOBODY AND THE SCREEN SAYS SO, because @7rq9hqn7 already ruled that the holder's copy is not touched, and a screen that stayed silent would let a person believe their counterparty had been told. Tradeoff: the wizard is the largest screen in the TUI and the first whose PROMPTS are built from somebody else's bytes — a schema's titles and descriptions become the questions a person is asked — so it inherits @6d6dklg8's filter rather than being exempt from it, and the fitness test grows to cover prompt text as well as output.
          children:
            The wizard walks a schema's whole shape, and its judgment may only ever re-ask = decision:
              nid: 29fgxphv
              why: >-
                Refines @9fnfvyhh, which ruled that the wizard asks for text and lets the schema judge it. That was the honest shape while SchemaEntry carried only the attribute block's top-level NAMES: a schema whose fields are objects — the real GCD 3.0.0's facet and constraints among them — could only have been served by asking a person to type JSON at a prompt, and the demo shipped against a deliberately flat schema because of it. Daniel commissioned the nested support on 2026-08-18 and ruled that the wizard should solve these problems rather than a file door solving them; @9fnfvyhh's rejection of an --attributes file therefore STANDS, and this node is what makes that rejection affordable. THE WALK LIVES IN THE LIBRARY. SchemaEntry.raw is public, so the TUI could parse the schema itself and no library change is strictly required; the change is made anyway because _attributes already encodes the subtle part — an ACDC offers its `a` section compacted to a SAID or expanded as an object, usually as a oneOf of both, and only the expanded one says what the credential is about — and a second walker in the TUI would re-derive that and get it wrong differently. So SchemaEntry gains a shape, and the flat attributes it already published is derived from that shape rather than computed twice. Additive: nothing that reads the old field changes. THE PATH CARRIES THE MEANING AND INDENTATION ONLY REINFORCES IT. A nested prompt is named by its dotted path — constraints.acts[0] — because prompts scroll, long ones wrap and destroy alignment, and a person answering the seventh question cannot see the first. This is the display doctrine's own rule that colour never carries a meaning alone (@79hc8zgy), applied to a second visual cue; indentation is kept because it helps the eye, and is never the only thing that says where you are. Rejected indentation alone, which was the first proposal. A COUNT IS A PROMPT, NOT A MACRO. Arrays are the part recursion does not solve, since an object has a fixed shape and a list has an unknown length; the wizard asks how many and then asks that many times, with the index in the path. A count is an ANSWER to a question heti asked, so it is typed as a bare number — giving it macro syntax would teach that the syntax means "answering normally", which is the one thing it must not mean. THE REVIEW STEP IS WHAT MAKES A WRONG ANSWER CHEAP. Nothing anchors until Registry.issue validates, so the wizard shows the assembled attributes and asks once before committing; a blank abandons. That is the same role multisig review plays as the surface a person consents on (@7eqlgph8's shape, applied to issuance), and it is the real answer to "what if I said three and meant four" — better than any undo, because abandoning costs nothing. MACROS ARE BRACKETED AND WHOLE-ANSWER-ONLY. <NOW>, <@alias> and <ME>, recognised only when the entire answer is the macro, with <<X>> escaping a literal. Rejected bare all-caps, which would shadow legitimate values: credential text is full of SCREAMING_CASE, an exerciseMode of ACT or a status of REVOKED, and a wizard that swallowed those would be unusable. <@alias> is how @9fnfvyhh's promise that the wizard completes AIDs from contacts is finally kept for every field rather than only for --to, which matters because a GCD-shaped schema carries AIDs in nested fields no flag can reach. Deliberately no date arithmetic: <NOW+30d> is the first step of designing a date language inside a prompt, and where heti knows the sensible value an inline default serves better with no syntax at all. THE PROMPT'S JUDGMENT MAY ONLY EVER RE-ASK. The wizard now checks enum, the length bounds, the numeric bounds and pattern — a second, weaker copy of what the schema enforces, which is a thing worth fearing in exactly one direction. Being MORE PERMISSIVE than the schema costs nothing: the issuance fails at validation, which is where it failed before this node existed. Being MORE RESTRICTIVE makes a valid credential unissuable, and with the file door rejected there is no way around it. So a failed check warns and re-asks once, and the same answer given twice is accepted — the check is advisory by construction rather than by getting every case right, which kills the whole divergence class in one rule. Three traps recorded because each would have produced exactly that forbidden direction: exclusiveMinimum and exclusiveMaximum are NUMBERS in draft 2020-12 and not the draft-04 booleans they look like; numeric checks apply only where type is exactly integer or number, never a union like ["integer","string"] where a non-numeric answer is legitimate; and JSON Schema's pattern is UNANCHORED, so it is re.search and never re.fullmatch, and a pattern that will not compile under Python's dialect is skipped rather than treated as a failure. No complexity screen guards the regex. Daniel ruled it unnecessary and the reasoning holds: keripy's Schemer.verify already runs a schema's patterns through jsonschema, so heti executes them at issuance today and the prompt only moves that earlier; a pathological pattern breaks every validator that touches the schema rather than heti alone; and a catastrophic match is interruptible, measured on Python 3.14 rather than assumed. Tradeoff: the wizard is now much the largest screen in the TUI, and its recursion walks attacker-authored structure — so its depth is bounded, the constructs it cannot walk are refused BY NAME rather than guessed at, and every prompt at every level is composed through the same filter, which is what the prompt fitness rule already enforces.
        The schema says where a nonce goes, and heti fills every slot it offers = decision:
          nid: 8znj834r
          why: >-
            heti mints a salty nonce into every slot the named schema declares one for — the top-level `u`, and the `u` in the attribute block’s object arm — and into every aggregate block unconditionally. The caller may supply a value for any slot or suppress the lot by name. Chose schema-directed over unconditional minting because the schema is where the disclosure design already lives and heti holds no policy seam: a credential’s correlation posture is the schema author’s decision, expressed in the field set, and heti’s job is to honor it rather than to hold a privacy opinion of its own. Unconditional minting was rejected on measurement — `attestation` and `bindkey` set additionalProperties false without declaring `u`, so heti would refuse to issue them at registries.py:146, where it validates before anchoring, turning a privacy default into an outage. Never-minting was rejected harder: five live schemas (face-to-face, proof-of-control-1.1.0, sedi-guardian, sedi-id, sedi-present-age-portrait) put `u` in their attribute block’s required list, so Registry.issue as it stood could not issue them at all — the nonce is not a nicety there, it is the missing parameter. This CORRECTS rather than reopens the sentence at registries.py:127. @895yr58n ruled on registry STATE blinding and that deferral stands whole on tick 7vhf; the credential nonce answers a different attack, and the public-registry ruling is what creates it — the upd event publishes the ACDC’s SAID as `td` in the clear, so an observer who knows issuer, registry, schema and issuee confirms a guessed attribute by recomputing the SAID. Measured 2026-09-13 against the pinned fork: a one-boolean credential’s published `td` reproduces exactly under the correct guess and not under the wrong one, and a top-level `u` breaks the match. The asymmetry between the sections is why aggregate blocks are unconditional. In the attribute section a nonce is a DEFENCE; in an aggregate it is STRUCTURE, because a withheld block travels as a bare SAID — measured the same day, an undisclosed boolean block’s SAID recovers its value by guessing, and does not once the block carries a `u`. A schema forbidding a nonce in an aggregate block has asked for a selective disclosure that is not one. Where a schema offers no slot heti mints nothing and says so: the Issuance names which slots it filled, so the omission reaches the caller as data rather than as a warning nobody reads. SCOPE, stated so nobody reads a system property out of a field decision. This node buys blinded CONTENTS and nothing else. Issuance timing stays public, every credential is its own anchored TEL event, and the issuer-holder pairing is inferable from the anchor sequence however well the contents are blinded. The rest of correlation resistance — bulk issuance, pre-created registries — is choreography rather than a field: it changes who provisions what and when, no consumer asks for it, and defaulting it would claim a property the deployment does not deliver, the mistake review PRV-F1 caught in shipping bup without churn. Deferred on tick ``6zxo`` with @895yr58n’s falsifier shape: a consumer that demonstrably needs it. Tradeoff: heti now reads the schema’s SHAPE to decide what to build, a second reading of a document it already validates against, and a schema whose attribute arm is structured unusually gets no nonce rather than a wrong one.
        An aggregate credential is targeted, and heti issues it as acm with an A section = decision:
          nid: 4trv8p9d
          why: >-
            An ACDC carrying an aggregate section is a TARGETED credential in heti’s model, and heti issues one as an `acm` with an `A` section rather than as an `acg`. Chose acm because it keeps `rd`: an aggregate anchored directly, with no registry, can never be revoked, and expiry becomes the only control — the residue arf-interop recorded at @o2rwvtrb when it had to stand in a sedi-age-shaped aggregate by hand. Chose targeted over affidavit because the shape the corpus actually builds names an issuee: keripy’s SEDI worked example carries it in aggregate element 1 as a {d, u, i} block, and heti’s own fixture mirrors it (tests/produce/test_verify_acdc.py:661). That forces presenter-binding to change, and the change is this node’s security content rather than a consequence of it. ipex.py:201 reads the issuee from sad["a"]["i"] alone, and messaging.acdcmap admits exactly one of attribute or aggregate, so an aggregate has no `a` section and every aggregate credential is judged untargeted today — presenter None, STRANGER_PRESENTER never reached, nothing retained. Against @8wgrc4ld that is not a gap in a check but a MISREPORT of what the artifact is: untargeted means affidavit, "no verifiable mechanism for delegation of authority", and heti would be saying that of a credential issued to a named party. Whether keripy is blind the same way is being researched separately, and nothing is raised upstream until it is. The obvious attack on reading an issuee out of a disclosable block is that the holder controls disclosure, so withholding the issuee block would downgrade a targeted credential into an affidavit a stranger may present. It closes in the SCHEMA, not in heti: a targeted aggregate’s schema requires the issuee block, so a disclosure missing it fails validation before targeting is considered. heti fails closed on its own side regardless — an aggregate whose issuee block is absent is judged untargeted, and a verdict that cannot see an issuee never claims a presenter. Tradeoff: a security property now depends on a schema being written correctly, which heti cannot check for schemas it did not author, so bakobo/schema is told this in the same breath as the capability. CORRECTED 2026-09-14, hours after this node was written and disclosed rather than rewritten: the presenter-binding paragraph above describes a state that had already been fixed when this was committed. @u75gb3uv landed on main the same day and routed the lookup through SerderACDC.iseaid, closing tick 3og2, so "every aggregate credential is judged untargeted today" was true when the analysis behind this node was done and false by the time the node recorded it. The correction improves the decision rather than weakening it: asking the fork is better than the scan-for-an-`i`-field rule this node would otherwise have implied, because a second lookup here would be heti holding a second opinion about what an ACDC issuee is. Two consequences that node pins and this one must honour. `iseaid` is STRICTLY POSITIONAL — it reads sad["A"][1]["i"] — so heti places the issuee block at element 1 and nowhere else, and an aggregate whose issuee sits elsewhere is untargeted to every keripy reader (tick 4gnp's second caution). And a WITHHELD issuee block is indistinguishable from no issuee at all, since `iseaid` returns None for both, which is tick 4gnp and is what the schema requirement in the paragraph above answers — together with heti's own half, that the disclosure verb never withholds element 1.


            SUPERSEDED IN ITS ilk HALF, 2026-09-15, by @3fp05p2f, and disclosed rather than rewritten for the reason the 2026-09-14 correction above was. The `acm` choice this node records rests on a premise that is measurably false: acg does not sacrifice `rd`, it REQUIRES it, because acg is fixed-field with no optional fields at all (keripy serdering.py:512 declares `Ilks.acg` with `rd` among its `alls` and an empty `opts`; :53 says an empty `opts` means every `all` is required). So the sentence "Chose acm because it keeps `rd`" names a tradeoff that does not exist, and the revocability it was protecting was never at risk. The error was not reasoning from a fact heti lacked — @4czy0v2y, twenty-odd nodes away, reasons correctly from the SAME property about `e` and `r` — but failing to ask whether the property generalised to the field this node cared about. What still stands, and is the reason this is a correction rather than a deletion: everything here about TARGETING. The issuee belongs at aggregate element 1, `iseaid` is strictly positional, a withheld issuee block is indistinguishable from no issuee, and the schema half of that hole closes in the schema and not in heti. @3fp05p2f inherits all of it unchanged.

        heti owns the holder-side partial disclosure of an aggregate = decision:
          nid: 4wyvymuw
          why: >-
            Reducing an aggregate credential to a partial disclosure — some blocks in full, the rest as bare per-block SAIDs — is heti’s verb, built over the fork’s Aggor.disclose(indices). Chose heti over leaving it to consumers because the alternative is already measured rather than feared: arf-interop built a sedi-age-shaped aggregate and its own disclosures_from_aggregate in its test fixtures, and that copy already disagrees with heti’s on claim names (over18 against ageOver18, tick 76zz) while reading sad["A"][0] as the aggregate’s identity — the attacker-controlled bytes ~26iw exists to refuse. Credential assembly living in a consumer’s fixtures is the duplication @q4m7tk exists to prevent, surfacing in the one place where getting it wrong is silent. The verification half needs nothing built: grant conveys ACDC bytes as they arrive, and _aggregated (verifying.py:213) re-derives the AGID on the far side and refuses a disclosure whose zeroth element disagrees. So this closes a half-bridge rather than building one, and the oracle is end-to-end — issue an aggregate, disclose a subset, have a verifier re-derive the AGID to the value the credential presents. Tradeoff: heti gains a verb that is neither issuance nor verification but a holder’s act on bytes it already holds, and the produce package has carried no such thing before.
        The rules section travels expanded or compacted, and heti opens both doors = decision:
          nid: 6lqnrpkh
          why: >-
            heti's `rules=` took a Mapping and nothing else, so it could not issue six live schemas in bakobo/schema: sedi-age, sedi-id, sedi-guardian and sedi-present-age-portrait declare `"r": {"type": "string"}`, and citation and org-vet do the same with a `const` pinning one exact SAID. The other family — gcd*, face-to-face, proof-of-control*, award, faa, ai-coder — declares `oneOf: [string, object]` and accepts either form, which is the family heti has been serving. So the narrowing was heti's own and not the fork's: keripy's acdcmap documents `rule` as `str|dict|None` where a str is the SAID of the rule section. This is @8znj834r's finding in a second field — a schema is where the design already lives, heti's job is to honor it, and a guard heti wrote turned that into an outage for a third of the corpus.


            THE STR AND THE MAPPING ARE NOT TEXT-VERSUS-SAID, and reading them that way is what produced the guard. An expanded rules section carries BOTH: its own `d`, which is the section's SAID, alongside the legal language. bakobo/schema's sedi-id/rules.json is exactly that shape — `d` = EA5O9z0TB932sm8kJIVdAIpwLpEWRWC5--VNS5r69frn over 3 KB of purpose-limitation and chain-link-confidentiality prose. What the two forms differ in is whether the section travels expanded or compacted in THIS serialization, and the most-compact SAID algorithm is built to make that difference free. Measured 2026-09-15 against the pinned fork: handing acdcmap the full mapping with compactify=True and handing it the bare string produce a BYTE-IDENTICAL ACDC SAID (EMdizusip_2p60xW_F6qvc9estxnxl9hkjjCciGzggNc). The same credential. The two calls differ only in what heti had to be told.


            BOTH DOORS, because they fail in different directions and neither covers the other (Daniel, 2026-09-15). `rules=<str>` is what a caller holding only a reference has, which is arf-interop's case: the governing framework is published separately and the credential names it. `rules=<Mapping>` with `compact_rules=True` is for a caller holding the document, and there heti DERIVES the SAID rather than being told it — keripy re-derives sedi-id/rules.json's own declared `d` exactly, measured the same day, so nothing is taken on trust. Compaction is a parameter on issue defaulting False, because it is lossy in the direction that matters: the compacted credential no longer carries the language a reader may need, and a caller who passes a rules mapping most likely means it to travel. Defaulting True would silently discard paragraphs for the whole oneOf family.


            THE MECHANISM IS THE FORK'S Saider, NOT acdcmap's OWN compactify FLAG, and the difference is not stylistic. `compactify` is a WHOLE-MESSAGE flag on SerderACDC that collapses every section carrying a `d`. Measured 2026-09-15: with a realistic expanded attribute section — `{d, u, i, ...}`, the shape the spec and every GCD schema use — compactify=True turned `a` into a bare SAID alongside `r`, destroying the credential's contents. heti therefore saidifies the rules mapping alone through coring.Saider and passes the result as `rule=<str>`, which is @4zqk7d's rule against a second implementation of event construction satisfied without taking a flag that does four things to get one. Saider.saidify raises when the mapping carries no `d`, so heti supplies the empty slot — the same posture as minting a nonce into a slot the schema declares, structure the fork's machinery needs rather than content heti invented. It also OVERWRITES a `d` that disagrees, silently, so heti refuses by name when the caller's declared `d` is not what the text derives: a mapping whose own SAID is wrong means the caller has mistaken what document they hold, and letting heti quietly correct it would issue against a belief nobody checked.


            THE STR IS SHAPE-CHECKED BECAUSE NOTHING ELSE CHECKS IT. Measured 2026-09-15: `rules="not a said"` and `rules=""` both build cleanly and pass schemer.verify, because the schema says only "string" — so a typo anchors, and the credential is revocable but published. heti cannot check what a SAID names and will not try; rules are surfaced and never interpreted (@3pszqp). It can check that the value IS a digest, through the fork's own Diger rather than a second opinion about CESR, and refuses by name when it is not. That is AGENTS.md's fail-closed line reaching as far as it can reach here. Leaving it to the schema was rejected on measurement rather than on principle: citation and org-vet's `const` would indeed catch a wrong SAID at validation, and the four SEDI schemas would not, so the check cannot live where only a third of the corpus implements it.


            BOTH ISSUE PATHS WIDEN. grouping.propose_issuance carried the identical Mapping guard, so a group could not jointly issue what a single issuer now can. heti issuing sedi-age alone but not together is the adjudicated-requirement-never-implemented gap @9fnfvyhh names, arrived at by omission rather than by anybody deciding it.


            Tradeoff: heti gains a parameter that changes the SHAPE of what it emits rather than its content, so one caller's verdict over a compacted credential shows a SAID where another's shows paragraphs, for credentials that are the same credential. @5j6lwe52's verdict already says which it is holding (verifying.py:115 names the expanded section's JSON, the bare SAID, and None as three distinct states), so the honesty is in place and the surprise is not. What stays unfixed and is ticked rather than solved: the EXPANDED path does not saidify at all, because acdcmap passes a Mapping through verbatim, so heti has always emitted expanded rules sections whose own `d` is whatever the caller typed, including empty. That is a pre-existing defect this node deliberately does not widen into. CORRECTED 2026-09-24: the #18 verdict hardening made that defect observable at verification, so _ruled now fills and checks d on the expanded path too; the corresponding tick 5awj is closed.


            UPDATED 2026-10-14 (tick 77ei): bakobo/schema#9 (2026-09-23) moved the SEDI family to Sam Smith's schemas, so the survey above is history. `sedi-id` is superseded for new issuance; `sedi-age` and `sedi-guardian` now declare `r` as `oneOf: [string, object]`, as `citation` and `org-vet` do, while `sedi-id` and `sedi-present-age-portrait` still take only the SAID. Both doors are still needed, because both shapes are still in the corpus.
        An aggregate credential is issued as an acg, and heti opens an edge door to build one = decision:
          nid: 3fp05p2f
          why: >-
            heti issues an aggregate credential as an `acg`, and `issue` gains an `edge=` door so it can build one. This CORRECTS @4trv8p9d, which chose `acm` on a premise that was false and measurable when it was written: that acm "keeps `rd`", and that an aggregate issued as an acg could never be revoked because expiry would be the only control. An `acg` carries `rd` MANDATORILY. keripy's field domain declares `Ilks.acg` with `alls=(v, t, d, u, i, rd, s, A, e, r)` and NO `opts`, and `FieldDom`'s own docstring says "When opts is empty than all alls are required" (serdering.py:512 and :53). Measured against the pinned fork 2026-09-15: `acdcagg(israid=…, regid=…)` yields ilk `acg` with `rd` equal to the regid, `serder.regid` populated, and `iseaid` resolving from `A[1]["i"]` exactly as before. heti's own tree already held this, in a different node and a different field: @4czy0v2y reasons from the identical property that "a fixed-field ACDC requires every field and spells emptiness as an empty map (spec-body.md:3018), so act and acg ALWAYS carry e and r". What forces `e` and `r` forces `rd`. Nothing about registry-anchoring or revocation was ever traded away; the trade @4trv8p9d recorded did not exist.


            THE FORCING FUNCTION IS A SCHEMA, NOT A PREFERENCE. bakobo/schema migrated the SEDI family to the ACDC v2 envelope (afd25af) and the published `sedi-age` (EBaOk8MWJv-mMOer7VySiiPMqBZbzLW7FQsZJR-lGCfu) now pins `"t": {"const": "acg"}`, requires all ten fixed fields, and closes `additionalProperties`. An `acm` is refused twice over — the const rejects the ilk, and the absent `e` fails the closure — so heti's acm aggregate could not be issued against the one schema it was built for. That is @8znj834r's finding in a third field and @6lqnrpkh's in a second: a schema is where the design already lives, heti's job is to honor it, and a narrowing heti chose for its own reasons became an outage for a real consumer (bakobo/arf-interop, blocked on its ticks 3qay and 7o46).


            THE EDGE DOOR IS NEW PUBLIC SURFACE, AND HETI SUPPLIES THE STRUCTURE RATHER THAN THE CONTENT. `issue(edge=…)` takes the edges' content; heti fills every `d` slot and mints every nonce, the same contract `_aggregated` already offers for aggregate claim blocks. Taking edges pre-formed was rejected on measurement rather than on taste: `acdcagg` passes `edge=` through VERBATIM and leaves `d` exactly as handed over (measured 2026-09-15), and `sedi-age` declares the edge `d` as a bare `"type": "string"`, which an empty string satisfies — so nothing between the caller and the wire would ever derive it, and a credential carrying an underived edge SAID would validate, anchor, and convey. keripy's own worked example builds `ageEdge` with `d=''` (bakobo/keripy tests/acdc/test_clc_disclosure.py:544) and asserts nothing about it afterward, so the upstream precedent argues the wrong way and is deliberately not followed. The mechanism is the fork's own `Compactor(mad=…, makify=True)` followed by `compact()`, reading the leaves back to reconstruct the expanded form — `Aggor`'s nested-section sibling — so @4zqk7d's rule against a second implementation of event construction holds here as it does for aggregates. Measured the same day: the inner edge's `d` is the SAID of the edge block alone, the section's `d` commits to the COMPACT form, and the pair round-trips stably.


            EDGE BLOCKS ARE NONCED UNCONDITIONALLY, for the reason aggregate blocks are. Both the edge section and each edge inside it offer a `oneOf` admitting a bare SAID, so an edge withheld on a disclosure travels as its digest; without a nonce its far node and its operator are recoverable by anyone who can guess them, and a disclosure that withholds an edge would conceal nothing. `nonce=False` therefore refuses here exactly as it already refuses for an aggregate.


            THE DOOR OPENS ON BOTH ARMS. `acdcmap` takes `edge=` just as `acdcagg` does, so confining the parameter to the aggregate arm would refuse an attribute credential with edges for no reason except the order this work arrived in — the same arbitrary narrowing this node exists to correct. Restricting it would also be a refusal written into a published signature, which is the shape that has cost heti before.


            Tradeoff, and it is real: `sedi-age` CAN NO LONGER BE MINTED STANDALONE. Its mandatory edge names a `sedi-id` credential by SAID, so a `sedi-id` must exist first. That is a change to heti's issuance MODEL for this credential rather than to its serialization — a caller that held a one-call issuance now holds a two-call sequence it must order itself. heti does not check that the far node exists and will not: the far node may live in another lockbox entirely, and a check heti could only sometimes perform would be worse than one it never performs. A second consequence is recorded separately: a credential built this way carries a non-empty `e`, which heti's own verify path refused outright until the node that narrows that refusal.


            UPDATED 2026-10-14 (tick 77ei): since bakobo/schema#9 `sedi-age` is Sam Smith's Age schema, and its mandatory edge is `coreIdentity`, naming a `sedi-core` credential; `sedi-id` is superseded. The tradeoff above holds with Core in `sedi-id`'s place.
        An E1E edge is surfaced unwalked; every other edge still refuses = decision:
          nid: 7glgxqpp
          why: >-
            verify_acdc stops refusing every edge-bearing credential and accepts one whose edges it can SEE and whose every operator is `E1E`, surfacing the section as text it never interprets. Everything else about edges still refuses by name. Chose this over the three options tick 673b records — (A) write a v2 edge verifier in the fork, (B) implement the operator rules in heti, (C) leave edges refused — because all three answer a question the consumer did not ask. arf-interop does not need edges VERIFIED; it needs them NOT REFUSED, and it said so.


            WHY NOW AND NOT AT 673b's PACE. Tick 2esz set its own closing condition: edge verification is deferred "until a real consumer presents a chained credential". That consumer arrived. bakobo/arf-interop's pipeline.py:102 calls verify_acdc before anything downstream runs and does not catch its refusal, so the `acg` issuance door @3fp05p2f opens would have unblocked NOBODY — its ticks 3qay and 7o46 would have stayed exactly as blocked, with heti able to mint a `sedi-age` and unable to accept one. A door no consumer can walk through is not a smaller increment; it is not an increment. That is the specific thing that makes this worth doing in the same commission rather than deferring: not that the refusal is wrong, but that @3fp05p2f delivers nothing without it.


            THE OPERATOR SET IS THE FORK'S CLASSIFICATION, NOT HETI'S OPINION, AND IT IS NARROWER THAN IT FIRST LOOKS. keripy declares `UnaryOps = ('I2I', 'NI2I', 'DI2I', 'E1E', 'NOT')` and `DelegativeOps = ('I2I', 'NI2I', 'DI2I')` (vdr/verifying.py:41, :47), where the delegative subset is defined as those that "constrain the near ACDC's issuer relative to the far node's issuee". `NI2I` is in that subset. An earlier draft of this decision would have admitted `NI2I` alongside `E1E` on the reasoning that not-issuer-to-issuee asserts nothing about authority — that reasoning is heti holding a second opinion about what keripy's own grouping means, which is the posture @4zqk7d and @8znj834r both rule out. So the admitted set is exactly `E1E`, the one operator that constrains the ISSUEE rather than the issuer, and it is admitted because a consumer needs it rather than because it is provably safe in general. There is no concrete NI2I consumer, and inventing one to widen the set is the overbuilding this repo declines.


            RULES ARE THE PRECEDENT, AND THE ANALOGY IS IMPERFECT IN THE ONE PLACE THAT MATTERS. @3pszqp already has heti surfacing a rules section as text and never interpreting it, and edges get the same treatment for the same reason: the credential's own SAID commits to the section, so the text heti surfaces is exactly what the issuer signed, and judging it is somebody else's job. Where the analogy breaks is that rules are legal prose with no machine semantics, while an edge operator ASSERTS something a machine will act on. That asymmetry is the whole reason the admitted set is one operator instead of all of them: surfacing an unwalked claim of DELEGATED AUTHORITY is the case heti's fail-closed line is actually about, and it keeps refusing.


            OPACITY REFUSES, BECAUSE AN OPERATOR HETI CANNOT READ IS NOT AN OPERATOR HETI HAS CHECKED. A compacted edge section is a bare SAID and a withheld edge is a bare SAID inside the section; in both, heti can see that edges exist and cannot see what they assert. The existing suite already pins the compacted form (test_f7 exercises `compactify` both ways), and admitting it would mean accepting a credential whose edges might all be `I2I`. keripy also permits a LIST-valued `o` resolved latest-wins; heti admits only `o` as the exact string `E1E` and refuses a list, because "which member of this list wins" is a resolution rule heti would be reimplementing to answer.


            THE LIMIT IS NAMED IN THE FIELD, NOT IN A DOC SENTENCE. The verdict gains `unwalked_edges`, deliberately not `edges`: a caller reading `verdict.unwalked_edges` cannot come to believe heti walked them, whereas a caller reading `verdict.edges` past a docstring can. The name is doing the work a caveat would otherwise do badly, which is directive-10's "names carry the model" applied to the one field most likely to be misread. Its companion is a positive oracle rather than prose — a test asserting the verdict states that no far node was resolved and no operator rule was applied — because a negative requirement with no failing test is precisely how something gets argued, recorded, marked done, and silently not built.


            Tradeoff, and heti should not pretend it away: heti now hands back a verdict on a credential it has NOT fully judged, where before it refused outright, and a consumer that ignores the field name and the caveat is worse off than one that got an exception. That risk is accepted on two grounds. The refusal it replaces was not protecting anyone — it was blocking the only consumer heti has — and arf-interop's own posture is fail-closed, so refusing on an unjudged chain stays available to it as a policy choice at its own layer, which is where the policy belongs (@3pszqp, @89kk7cft). What stays unbuilt and is tracked rather than solved: heti resolves no far node, applies no operator rule, and detects no cycle, so a credential whose edge names a revoked, forged, or nonexistent far node verifies here exactly as one whose edge is sound. 673b remains the tick for actually verifying a chain, and this node is not a down payment on it.
          children:
            Sam Smith's E1E-with-NI2I pair is surfaced unwalked as E1E is = decision:
              nid: 7us89sk5
              why: >-
                Sam Smith's Age at keripy 9a8b7aa7, which the Summit now issues (schema this.i @3x2jtfxc), edges to Core with the operator list ["E1E", "NI2I"]. Under the rule above a list-valued o refuses, because keripy resolves a list latest-wins among its delegative operators and heti would be reimplementing that resolution to decide whether a delegation claim is surfaced. That reason does not reach this pair: it holds one delegative operator, so there is nothing to resolve, and that operator is NI2I, which suppresses the default I2I and asserts no relation between the near issuer and the far issuee. The pair therefore claims strictly less about authority than a bare E1E, which keripy reads as E1E plus a default I2I against a targeted far node, and which this node's parent already surfaces. So a list holding exactly E1E and NI2I, once each, in either order, is surfaced like E1E; every other list still refuses, including any with I2I, DI2I or NOT, or a repeated operator. Without it the browser wallet could not answer an over-21 request: it withholds Core from an Age disclosure (heti-wallet this.i @mlizdvrv), so the verifier sees the Age unwalked and refused it.
            The terminal says when a chain went unwalked = decision:
              nid: 8msd40ht
              why: >-
                The terminal says when a chain went unwalked, and not only the verdict object. @7glgxqpp put the caveat in the NAME of `AcdcVerdict.unwalked_edges`, reasoning that a caller cannot read the attribute without reading the limit. That works for a program and not at all for a person: `_standing` (tui/commands.py) rendered `verdict.state` alone, so a human at the terminal was told `Standing, checked just now: issued` about a credential whose chain heti had deliberately not followed, and the field name they never see did nothing for them.


                THE NARROWING MADE THE HUMAN'S POSITION WORSE, WHICH IS THE OPPOSITE OF WHAT @7glgxqpp INTENDED. Before it, an edge-bearing credential REFUSED, and a refusal is information: the operator learned that something about this artifact was beyond what heti handles. After it, they got a clean line and learned nothing. So for this one surface the change traded a loud unknown for a quiet one, and that is exactly the shape heti's fail-closed posture exists to prevent. Every other consumer gained; the person at the keyboard lost.


                Chose the sentence over the section. The terminal surfaces MEANING and not JSON (@52lcyt3r's posture for the whois line, and @3pszqp's for what a screen may interpret), and a human does not need the far node's SAID to act on this — what they need is that the chain was not followed, said in words. So the line states what heti did not do, and a caller wanting the edges themselves reads the verdict.


                Rejected leaving it on tick `52kr`, which is where it sat when this node was written. Two independent non-Claude security reviewers rated it high, and the panel's maintainability lens independently found the second site, so the judgement that a name-shaped caveat was sufficient was one only its author held. A limit @7glgxqpp calls unmissable cannot be visible solely where programs look.


                THE ASYMMETRY WITH RULES IS DELIBERATE AND IS NOT AN INCONSISTENCY TO CLEAN UP LATER. The terminal does not surface `verdict.rules` either, and that stays true. A rules section is INFORMATION the credential carries and a reader may want; an unwalked edge is a LIMIT ON WHAT HETI CHECKED. Treating them alike is what produced the gap — the rules precedent was reached for once already, in @7glgxqpp, and it is the wrong sibling. Anything that bounds the verdict's own authority belongs on the screen; anything the credential merely says does not.


                Tradeoff: every credential carrying an edge now costs a second line at a screen most heti users will never reach, since `sedi-age` is one family in one deployment. Accepted because the cost falls on the common case and the benefit falls on the case where being wrong matters. What this does NOT do is verify anything — the chain is still unwalked, tick `673b` still holds the real work, and a terminal that says so plainly is the most honest thing available until it lands.
        verify_acdc walks the chain when far nodes are presented = decision:
          nid: 7x58x34w
          why: >-
            verify_acdc gains `far=`, the far nodes a credential's edges point at, each as `(acdc, tel)` bytes exactly as the near credential arrives. When `far` is given, heti walks the chain: every edge's operator is applied, every schema pin checked, and every far node verified as a credential in its own right and then judged the same way recursively, so a Residence whose Core rests on a Utah agent credential verifies only with all three presented and all three sound. When `far` is omitted nothing changes, and @7glgxqpp's unwalked `E1E` still holds for the consumer it was built for. This is tick 673b's option (A), and the consumer it waited for (tick 2esz's closing condition) is the SEDI summit demo, whose Core and Residence credentials carry an `I2I` and an `["E1E","NI2I"]` edge that heti refused by design.


            THE OPERATOR RULES ARE THE FORK'S, IN A MODULE WRITTEN FOR THIS. keripy's v1 Verifier reads far nodes from a Reger and the v2 IpexHandler reads them from grant nests and a Regery, so neither can be called with bytes. bakobo/keripy branch `edge-verify` adds `keri.acdc.edging`: a storage-free evaluator over caller-presented far nodes, built on `keri.acdc.chaining`'s three-valued verdict lattice (taken unchanged from `feat/edge-operators`) and following that branch's v2 leaf, group and default-operator rules. heti supplies each far node's standing and maps the section's verdict to its own errors; it implements no operator rule, which is @4zqk7d's rule against a second implementation and the reason option (B) was rejected. Option (C), refusing edges forever, stopped being tenable when a consumer arrived with edges it could not drop.


            EVERY PRESENTED FAR NODE MUST VERIFY OUTRIGHT, AND ONLY WHAT EDGES ASSERT GOES THROUGH THE LATTICE. Each far node is parsed, fitted to its own schema, its issuer's KEL gathered within the caller's one `recency` bound, and its registry evidence vetted by the fork (`edging.registryStanding` over `regeventing.vet`), or its direct seal found. A far node that fails any of that refuses the whole call with the far node's own error, even where an `OR` group could have been carried by a sibling. Rejected reading those failures as lattice verdicts: a presenter who hands over broken evidence has made a mistake heti should name, and fail-closed refusal is the conservative side of the difference. What the lattice decides is only the operators, the pins, a withheld far node, and registry state, so an `OR` over a revoked and an issued far node is still carried by the issued one.


            THE REFUSALS ARE NAMED BY WHAT WENT WRONG IN THE CHAIN. A far node the edges need and the presenter withheld is `e.input.missing.evidence.farnode.f`; a far node whose registry says revoked is `e.state.conflict.acdc.revoked.farnode.f`, a child of the near node's own revoked code because it IS-A revoked credential; an operator or pin that does not hold is `e.proof.chain.edge.f`; an operator heti cannot evaluate (NAND, a compact edge, an unrecognized token) is `e.feature.unsupported.acdc.edges.operator.f`; a malformed section is `e.input.format.acdc.edges.f`. Presented far nodes no edge reaches, or one presented twice, refuse as `e.input.format.farnode.unneeded.f`, and more than sixteen as `e.input.range.farnodes.f`: evidence heti would gather KELs for and never use is a flood door, and bounding it is @43yrwwmz's rule. Each far node's credential and its registry evidence are also capped at 256 KiB apiece, checked on every pair before any is parsed, refusing as `e.input.range.farnode.oversize.f`: a count bound alone lets sixteen oversized pairs multiply parse, schema and registry work (bakobo/heti#12 review).


            THE NEAR NODE IS BOUNDED TOO (2026-09-26, tick 44qa). The per-part cap above left the credential being verified, and its own registry evidence, unbounded: `verify_acdc` parsed whatever it was handed. Both are now bounded before any parse, refusing as `e.input.range.acdc.oversize.f`, permanent. The credential takes the far node's 256 KiB, since a near credential and a far one are the same kind of object. Its registry evidence does NOT take 256 KiB, because @43yrwwmz makes a bound a flood guard and not a protocol opinion, and a near TEL is a whole registry chain: one registry commits many credentials, so a busy issuer's chain grows with every issuance and revocation, and at a few hundred bytes an event 256 KiB is under a thousand acts. The near TEL is capped at the Observer's answer bound instead (16 MiB, `observed.MAX_ANSWER`), which is also the only value that keeps `verify_current_acdc` from refusing a chain its own Observer was allowed to deliver. Rejected one shared number for both parts, which either refuses a legitimate busy registry or lets a credential weigh megabytes. What this does not settle: the far node's registry evidence has the same growth and still carries 256 KiB, so a far credential in a busy registry refuses as oversize; that is a separate question about the far bound, recorded on tick 44qa rather than changed here.

            THE FAR REGISTRY EVIDENCE TAKES THE NEAR ONE'S BOUND (2026-10-01, Daniel, tick 44qa). A far credential's registry evidence is the same object as the near credential's, a whole registry chain that grows with every act its registry commits, so the 256 KiB per-part cap refused a far credential from any registry past roughly a thousand acts, which contradicts @43yrwwmz's flood-guard-not-protocol-opinion rule as plainly as the near bound did. It is now 16 MiB, the near TEL's bound, so the two kinds of registry evidence are bounded by one number for one reason. A far node's CREDENTIAL keeps 256 KiB, since a credential does not grow with its registry. Rejected a smaller far-only number: any value under the near bound refuses, as a far node, a chain heti would accept as a near one, and which node a credential sits at is the presenter's choice of question rather than a property of the bytes. Rejected a total budget shared across all far registry evidence: it would make one far node's admissibility depend on what else was presented beside it, a refusal nobody could diagnose from the node that tripped it. Tradeoff: sixteen far nodes may now carry up to 256 MiB of registry evidence between them, so the per-part bound is no longer what keeps a verify call small; the grant envelope (@rhiwlxp4) and every fetch door are, and a caller handing verify_acdc far pairs directly holds them in memory already.


            NOT AND DI2I ARE EVALUATED, AND THAT GOES FURTHER THAN THE FORK'S OWN IPEX PATH. `NOT` is the Kleene negation of the far node's verdict, the spec's text (spec-body.md:1211), and withholding cannot satisfy it because not-unknown is unknown. `DI2I` climbs the near issuer's delegators through the KELs heti already holds. `feat/edge-operators` leaves both unevaluated; the divergence is recorded in `keri.acdc.edging`'s docstring so whichever lands second reconciles it knowingly.


            A REGISTRY THAT DOES NOT ESTABLISH STANDING REFUSES BEFORE THE LATTICE. The fork's `registryStanding` answers `unknown` when a far node's verified head states nothing, or states something that is neither issued nor revoked, and the first cut handed that verdict to the lattice, where an `OR` whose other member stood would carry the group past a far node heti had not established (found by Copilot on bakobo/heti#12, 2026-09-23). That broke the rule above that every presented far node verifies outright, so such a far node now refuses with `e.state.missing.farnode.standing.f`, permanent, before any operator is read. A missing anchor was already refused before the lattice, as the retryable `e.state.pending.anchor.r`, because its cause is the fork's exception. REVOKED STILL ENTERS THE LATTICE, deliberately: it is a determinate, verified fact about a far node whose evidence checked out in full, so it is exactly the kind of fact the m-ary operators exist to combine. An issuer who wrote `OR` over two authorizations meant either to suffice, and `NOT` means nothing unless a revoked far node reaches it as invalid. What an unestablished standing lacks is not a truth value but evidence, which is what this path refuses.


            A SCHEMA PIN IS CHECKED AGAINST THE FAR NODE'S FIELDS, NOT ITS WIRE BYTES. The fork's `Schemer.verify` reads JSON only, and `keri.acdc.edging` handed it the far node's raw serialization, so a CBOR or MGPK far node, which `verify_acdc` accepts under @2ce9tr0y, failed every pin as undecodable and refused as `e.proof.chain.edge.f` with a UTF-8 error for a cause (measured 2026-09-23). That fails closed, but it is a false refusal and a misleading one. heti's schema resolver for pins now hands the fork a schema that validates the re-serialized field map, the same move `_fitted` already makes for the far node's own schema, so a pin judges the fields the SAID committed to whatever kind carried them. The root fix belongs in `edging.pinned` and is committed on bakobo/keripy `edge-verify`; heti's adapter can go when the pin carries it.


            Tradeoff: every far node costs a KEL gather and a registry vet, so verifying a Residence costs three verifications where it cost one, and the caller must now carry and present the chain it rests on. Accepted because the alternative was a verdict that said nothing about the claim the credential exists to make. What this does not do: fetch far nodes heti was not handed, accept a blinded (`bup`) far-node head without a disclosure (tick 7vhf, R4 item H6), or build a rich presentation (R4 item H8).
          children:
            a concealed issuee and an unresolved item never outrank what the chain can decide = decision:
              nid: 48sfwh2p
              why: >-
                Carries keri-conformance-suite's sedi-1 rules default-operator, unresolved-grading and failure-precedence (suite this.i 3g4le6js) into the chain walk @7x58x34w built, as Daniel chose on 2026-10-25 (Q-HZG2) to correct heti before the cases that grade these shapes are published. Two rules, and the reason they are recorded together is that the second decides what the first may outvote. CONCEALMENT: AN EDGE WHOSE DEFAULT OPERATOR TURNS ON A CONCEALED ISSUEE IS UNDECIDABLE. An edge with no I2I, NI2I, DI2I or E1E takes I2I when the far node has an issuee and NI2I when it has none (ACDC line 1199/1201). The fork's edging asks `iseaid`, which reads None where the issuee position is concealed: `a` compacted to its SAID, `A` compacted, or an aggregate whose element 1 travels as its SAID. So the walk appended NI2I to a credential that may well name an issuee, and the issuer relation the rule calls for was never checked. The far node's issuee is not absent, it is unknown, and an operator chosen from an unknown is unknown. heti reads concealment with the same predicate @2zj4n54h's bound_issuee uses for admit, so the two doors cannot disagree about which bytes hide an issuee, and a concealed far node reached by a default-operator edge enters the fork's lattice with an unknown standing that names it; the section's unknown refuses as FAR_ISSUEE_UNDISCLOSED under e.input.missing., permanent, since the same bytes never disclose more. It goes through the lattice rather than refusing before it, so an OR whose other member stands is still carried, exactly as for any edge that cannot be decided. An explicit I2I, DI2I or E1E to a concealed far node is left as the fork answers it, invalid, because the operator was the issuer's choice and fails closed; only the default path, where heti itself picked NI2I from a blank, was wrong. The standing is per far node, not per edge, so an explicit NI2I edge to a far node that some other edge reaches by default also becomes unknown: accepted, because it can only turn an accept into a refusal and the shape is contrived. PRECEDENCE: A DEFINITE FAILURE OUTRANKS AN UNRESOLVED ITEM WHEREVER THE ALGEBRA COMBINES THEM. sedi-1 says a bundle holding both a failed check and something not evaluable is invalid, so that withholding one item never changes a rejection into a request for more. Two places let unresolved win. The fork's OR is Kleene disjunction, so OR(unknown, invalid) is unknown; heti now passes edging a reducer table whose OR is valid when any member is valid, else invalid when any is invalid, else unknown, which is the suite's combine() and is the overridable table chaining.MAryReducers exists for. AND is unchanged, being Kleene conjunction already. And the far-node loop refused on the first far node that could not be verified, before the lattice ran, so a far issuer's absent KEL hid an I2I failure on a sibling edge. Now a far node whose KEL gather or standing refuses with an unresolved error (retryable, e.input.missing. or e.feature.unsupported., the same three families heti's own codes already mark as not evaluable) is set aside, enters the lattice as unknown, and the lattice runs; if it answers invalid, that refusal wins, and otherwise the set-aside error is raised as before. @7x58x34w's rule that a far node which does not verify is never outvoted is kept: an OR carried by a sibling still refuses with the set-aside error, so this only ever turns an incomplete into an invalid. A definite far-node failure (a forged seal, a misfit) still refuses at once, since it is already the invalid the rule asks for. The new OR is deliberately not monotone: OR(unknown, invalid) is invalid although the unknown might have turned out valid, and that is sedi-1's choice, not an accident of the algebra, because the alternative would let what a presenter withholds decide which answer they get. What must never happen is a definite failure manufactured from missing evidence, so a DI2I that needs the delegation of an identifier whose KEL was set aside is undecided, an unknown in the lattice like any other, rather than read as no delegation. heti gets that by driving the fork's own walker through a subclass whose relation() turns that one lookup into an unknown, which leans on edging._Walker, a private name of the pinned fork; accepted because the pin is exact and the alternative is a second evaluator. Rejected stopping the walk at the first such lookup, which let it hide a failing sibling edge (codex's hostile pass on this land, p1.1), and judging the edges twice, with the delegation present and absent, which still let the DI2I carry an OR beside a failure (p2.1). AN UNDECIDED EDGE STILL HAS ITS SCHEMA PINS JUDGED (2026-10-25, the PM on tick 4wjx). The fork's leaf reads an edge's pins only once its operator relation is valid, and returns before reading them at all when an operator is unrecognized, so an edge whose relation is undecided (an unrecognized operator, or a DI2I over a set-aside key state) and whose far node fails the pinned schema answered incomplete. That is a definite failure behind an unresolved item, the same class as the rule above. heti's walker subclass now checks a leaf that comes out undecided: when its far node was presented, the edge's pins (its own and its groups') are judged with the fork's own pinned(), and a failing pin makes the leaf invalid. A pin that cannot be resolved stays unknown, and a leaf already valid or invalid is untouched, so nothing moves toward accept. Rejected overriding the whole leaf, which would copy the fork's operator logic into heti; the check reuses the fork's pin resolution and runs only after the fork's own answer. Rejected changing explicit-operator grading to match the suite model's i2i-hidden reading, which is out of the brief and moves no verdict toward accept. Rejected a profile switch like strict_direct: invalid over incomplete only ever refuses what was already refused, and the acdc-v1.0 cases do not exercise the shape. Tradeoff: a verifier now reports EDGE_UNSATISFIED for a bundle that is also missing evidence, so a caller who would have fetched the missing KEL and retried learns instead that retrying cannot help, which is the point.
            DI2I reads the delegator's anchor through keripy's shared climb = decision:
              nid: 9l888c39
              why: >-
                DI2I asks whether the near issuer is the far issuee or a delegated AID of it, and heti now answers that the way keripy's own Verifier does since WebOfTrust/keripy#1564 (merged upstream 2026-11-04): by `keri.acdc.relating.delegationRefusal`, which climbs the issuer's delegators and requires at every hop that the delegator ANCHORED the delegate's `dip` and does not carry DND. Until now heti handed `keri.acdc.edging` a resolver reading `kever.delpre`, which is the delegate's own claim in its `dip`, not the delegator's consent.


                THE CLAIM IS NOT THE CONSENT, AND HETI ALREADY HOLDS CLAIMS NOBODY CONSENTED TO. keripy accepts a locally owned delegated inception without any seal (`validateDelegation` returns early for local events), which is exactly why heti has `approved` at all (@8vhr5458, test K1). A lockbox holding an unapproved delegate therefore has a key state whose `delpre` names a delegator that never agreed, and the `delpre` resolver read that as delegation. heti's issue verb refuses an unapproved facet (Y10), so heti itself would not mint such a credential, but `verify_acdc` judges bytes from anyone, and a verdict that depends on whose lockbox runs it is the conformance seam @4zqk7d rules out. The same exemption skips the DND refusal, so the climb re-reads DND per hop. Rejected keeping `delpre` with a separate approval check: that is a second encoding of a relation keripy now encodes once, which is how its two evaluators came to disagree before `chaining` existed.


                A DELEGATION NOT YET ANCHORED IS PENDING, NOT REFUSED. `delegationRefusal` answers three ways, and `edging` keeps all three: decided for, decided against (the chain tops out without meeting the far issuee, or a delegator carries DND, both fixed at inception), and not yet decidable (a KEL or an anchoring seal the climb needs is not in hand). The third becomes the retryable `e.state.pending.approval.edge.r`, a child of the delegatee's own `e.state.pending.approval.r` because it IS-A delegation awaiting its delegator's seal, seen from the verifier's side. Mapping it to the existing undecidable-operator code would have told a caller "never" about something one arriving event settles.


                NO DEPTH BOUND. `edging` capped the climb at 32 delegators because its resolver was the caller's and might not terminate. The climb is now keripy's over a finite key state with a visited set, and #1564's reasoning holds: a bound lets two conforming verifiers disagree on identical bytes with no wire-visible cause, and depth is the delegator's to bound with DND.


                THE PIN MOVES TO A FORWARD-PORT, NOT TO UPSTREAM MAIN. bakobo/keripy `sedi-substrate-v4` (heti's pin) predates #1564, so its v1 Verifier raised "DI2I validation is not implemented" and `edging` had only the `delpre` resolver; the paper's "implemented in a fork being contributed" held only for a branch nothing pinned (why-acdc gap G13). The new pin merges #1564's upstream commits, which sit on 927c0cb8 and so keep their upstream identity, brings `relating` verbatim from upstream 02bdf54a, and switches `edging` to it. Rejected re-pinning onto upstream main: 135 commits including #1681's escrow split, a re-pin far larger than the change, and one the summit freeze argued against. Upstream's v2 IPEX DI2I (30622707) is not carried, because it depends on #1681 and heti does not use that path; tick 46qp records the reconciliation either way.


                INSIDE THE CHAIN WALK OF @48sfwh2p. That walk drives the fork's `_Walker` through a heti subclass, and the subclass now passes `delegationRefusal` to it as the delegation check, so the climb runs inside the walker with heti's OR and its set-aside rule both in force. When a far node was set aside, the climb reads key state through a view that raises at any identifier whose KEL was set aside, and the subclass turns that into an undecided edge. So a hop over set-aside key state is neither pending nor "not delegated", and the walker never asks DI2I a question that the observation already failed to answer. Outside that case, a pending climb is DELEGATION_PENDING, and FAR_ISSUEE_UNDISCLOSED is checked before it, since a concealed issuee is a permanent unknown that no seal settles.

                Tradeoff: an issuer whose delegator's anchoring event has not reached the verifier now gets a retryable refusal where the `delpre` resolver would have accepted. That is the fail-closed side, and for an issuer heti observed it should not arise: keripy accepts a non-local delegated inception only after finding its anchor, and heti's observation replays the delegation chain with the KEL (consume/witnesses.py), so the climb finds the seal keripy already checked. Where it does arise, the delegate's own lockbox, the refusal is the correct answer until the delegator approves.
        IPEX conveys verified far evidence as signed nested artifacts = decision:
          id: rhiwlxp4
          why: >-
            A recipient of an edge-bearing Core must verify the same far credentials that
            verify_acdc walks. A grant that carries only the near ACDC and TEL can be admitted
            while its I2I claim remains unwalked, so a receipt would overstate what the exchange
            proved. Grant therefore accepts the existing `(acdc, tel)` far pairs and commits each
            far ACDC SAID and ordered TEL SAIDs in the signed exchange body. Admit checks the
            complete sequence of nested artifacts against those names before gathering or signing,
            then passes the recovered pairs to verify_acdc's one judgment path. The far evidence
            follows the same count and per-part byte bounds as verify_acdc; the whole grant is
            capped before its parser runs (see the ceiling paragraph below). No uncommitted extra nest is
            accepted. Absent far evidence keeps the old grant shape and old unwalked
            verdict for callers that have not opted into chain judgment. AdmitResult returns the
            verified pairs so a holder can regrant the same chain without reconstructing it.
            Chose explicit evidence over fetching by edge SAID because the grant is an offline
            artifact and fetching would make admission depend on an untrusted network source.
            THE CEILING IS 32 MiB, the most heti takes from any one answer (`FETCH_CAP`,
            @43yrwwmz) (2026-10-01, tick 44qa). It was nine MiB, sized as sixteen 256 KiB far pairs
            plus one MiB, and that arithmetic stopped describing anything once registry evidence
            was allowed 16 MiB per part: nine MiB already refused a grant whose near registry was
            busy. A sum of the per-part bounds (seventeen times 16.25 MiB) would be a ceiling no
            fetch door could deliver, so it would bound nothing real. 32 MiB is the largest single
            answer any heti door accepts (`FETCH_CAP` for OOBIs, `ANSWER_CAP` for witnesses; the
            courier defaults to 4 MiB and takes a per-call cap), so a grant at the ceiling is one a
            caller could actually have received. Within it, a near and a far
            credential from two busy registries fit together. Tradeoff: a grant whose far chain
            carries several busy registries refuses as oversize even though each part is within
            its own bound, which is the envelope doing its job; such a chain is presented to
            verify_acdc directly instead.

            ONE KERI MESSAGE CANNOT EXCEED 64**4 - 1 BYTES, and the exchange body is one message.
            A v2 version string spends four base64 characters on the size (measured 2026-10-01:
            a body past it fails keripy's own round trip with an uncoded ValidationError). The
            nine-MiB ceiling hid this, since nothing could reach it; at 32 MiB a long message or a
            busy registry's list of event SAIDs in `a.tel` can. So grant estimates the body before
            building it and refuses as `e.input.range.grant.body.oversize.f`, with headroom for
            the fixed fields so the estimate errs toward refusing. Attachments ride outside the
            body, which is why the envelope ceiling and the body limit are two bounds.

            THE CEILING APPLIES AT THE SENDER TOO. The first cut bounded only
            received grants, so an unbounded message could make grant emit bytes its own admit
            and spurn would refuse. Grant checks the encoded message before building and then
            the complete signed wire before returning it; the second check includes every
            attachment and covers the case where individually bounded far parts add up. A
            refusal uses the same named size error as the receiver. Checking only the message
            would leave the combined envelope hole, while checking only after signing would
            spend work on an obviously excessive string.
        heti fills the attribute block's d, and a holder conceals a named sub-block = decision:
          nid: 9qlhzd30
          why: >-
            heti fills the attribute block's `d` slot when the schema declares one, and `disclose` gains an attributive arm that conceals a named sub-block. Together these make an attributive credential compactable, which is what partial disclosure of an `a` section requires. This CORRECTS an omission rather than adding a feature: heti's own `schemas.py:21` already declares `_ENVELOPE = ("d", "u", "i", "dt")` as "the attribute-block keys heti fills in itself when it issues: the block's own SAID, its privacy nonce, the issuee and the issuance datetime", and the schema-listing surface has been telling callers so since it was written, while `_minted` (registries.py:486) filled only `u`. The contradiction lived inside heti and was reported from outside it, by bakobo/schema during the award 2.0.0 migration.


            THE DEFECT IS ISSUANCE, NOT ONLY DISCLOSURE, and that is larger than the report claimed. Measured against the pinned fork 2026-09-15: an attribute mapping with no `d` key is fully expanded during most-compact computation, so `compactify=True` returns the section unchanged and nothing can ever be reduced. That much bakobo/schema measured. What it did not measure is that a schema which REQUIRES `a.d` refuses the credential outright, at the `schemer.verify` that `Registry.issue` runs before anything anchors -- `'d' is a required property` -- and every one of the eighteen schemas published in bakobo/schema declares `d` in its expanded attribute arm, most of them requiring it. So for those schemas heti could not issue at all, not merely could not compact. This is @8znj834r's finding in a fourth field: there, five live schemas put `u` in their attribute block's required list and `Registry.issue` as it stood could not issue them; here it is `d`, and the reach is wider.


            SCHEMA-DIRECTED, NOT UNCONDITIONAL, for the reason @8znj834r already ruled and for the same measured cost. A schema that closes `additionalProperties` without declaring `d` refuses a credential whose block carries one -- measured the same day, refused at the same validation, before anchoring -- so unconditional filling would turn a disclosure default into an outage for exactly the schemas that did not ask for it. Schema-directed filling is byte-for-byte identical to today's behaviour for any schema that declares no `d`, and fires only where the schema author designed for it. CORRECTED 2026-09-24 AFTER #18 REVIEW: that byte-for-byte promise holds for accepted input, but keripy treats every nested mapping with a `d` as a SAID leaf even when the outer attribute section has no `d`. The verifier now checks that stated value; issuance must make the same check before anchoring even on the no-outer-`d` path. A mismatched nested `d` refuses by name, while a correct one passes through unchanged. This keeps the schema-directed outer slot and avoids issuing a credential heti itself would refuse. The schema is where the disclosure design already lives and heti holds no policy seam; that reasoning is @8znj834r's and it is not re-derived here, only applied to a second key in the same envelope.


            THE MECHANISM IS THE FORK'S, NOT A WALK WRITTEN HERE. `Compactor(mad=..., makify=True, kind=Kinds.json)` followed by `compact()`, reading `leaves` back to reconstruct the expanded section -- precisely what `_edged` already does at registries.py:637 for the edge section, so @4zqk7d's rule against a second implementation of event construction holds. The order is the spec's and not a preference: a nested block's `d` is the SAID of that block alone, and the section's `d` is derived over the COMPACT form, where every nested block is its bare SAID. That is what lets a holder withhold one block without changing the section's identity, and it is the same rule test_aggregates.py already pins for edges.


            THE NESTING TRAP IS WHY THE TOOL MATTERS. `Saider.saidify(sad=block, label="d")` reproduces the compaction value exactly for a FLAT block, and silently does not for a nested one: measured 2026-09-15, a block carrying a nested `details` derives `EJcUICy_...` flat against the `EPPWcFRQ...` that most-compact computation actually uses. A flat saidify would therefore have produced a credential whose own `a.d` disagreed with what any verifier recomputes -- correct for the schemas heti had fixtures for and wrong for the two that matter most. Compactor plus `compact()` is right by construction because it IS keripy's algorithm; the flat call is right by coincidence.


            GRADUATED DISCLOSURE OF AN ATTRIBUTE SECTION WORKS, and this node records it because the corpus said otherwise. bakobo/schema's award/index.md tells a reader to "treat the partial layer as a design intent the schema is shaped for, not a form you can present". Measured 2026-09-15 on the award shape -- `a` expanded with a nested `details` block -- all three layers (full; `details` reduced to its SAID; `a` reduced to its SAID) carry ONE identical top-level SAID and all three round-trip through `SerderACDC(raw=)`. So the same issuer signature and the same TEL entry stand behind every layer, which is the whole property partial disclosure needs. The verify half needs nothing built, for the reason verifying.py:248 already records: a tampered expanded section fails the ACDC's own most-compact SAID check, so any layer that parses is one the credential's SAID committed to.


            THE VERB CONCEALS BY LABEL WHERE THE AGGREGATE ARM REVEALS BY INDEX, and the asymmetry is the point rather than an inconsistency. An aggregate withholds unless a block is revealed, so `reveal=(2,)` names wire indices and a holder who names nothing discloses nothing. An attribute section is the opposite: it travels whole unless something is reduced, so the default is disclosure and the parameter names what to take away. bakobo/schema's own docs/choosing-attribute-vs-aggregate.md says the attributive form's one advantage over an aggregate is label-based pathing for disclosure negotiation, so indices would discard the reason to choose `a` at all. Three consumers exist and the rule of three is not stretched to reach them: sedi-id 2.0.0 carries ten independently-compactable nested blocks, award carries `details`, citation carries `content`.


            BOTH ISSUE PATHS WIDEN, which closes a gap wider than the one tick 5nto recorded. `grouping.propose_issuance` calls `acdcmap` directly and has never gone through `_minted`, so a jointly issued credential receives no nonces AT ALL -- @8znj834r's rule never reached the group path, and nothing said so. Routing the group path through `_minted` fixes the nonce gap and the `d` gap in one act. That a group could not issue what a lone issuer can is @9fnfvyhh's gap arrived at by omission for the third time, and one copy of the resolution is what keeps the two verbs from drifting apart again.


            WHAT bakobo/schema IS TOLD, because two of its three findings resolve here rather than upstream. Its report named two suspected fork defects. The first is not a defect: `Compactor(mad=block, makify=True).said` answers a different question, since Compactor defaults to CESR-native serialization and, without `compact()`, derives over the nested-expanded form; given `kind=Kinds.json` and `compact()` it returns exactly the value compaction uses, and `sectattr` is a section-message builder rather than a SAID calculator. There IS a supported way to compute a publishable block SAID and heti has been using it for edges since @3fp05p2f. The second is real and is already heti's tick 5awj, recorded for the rules section: `acdcmap` passes an expanded section through verbatim, so a caller-supplied `d` ships as the empty string. This node closes that hole for `a`; it stays open for `r`. CORRECTED 2026-09-24: the #18 verifier SAID check required the expanded r issuance path to fill its root d, and _ruled now does so.


            TRADEOFF, and it is a wire-visible one. For any schema declaring `d`, the credential heti emits for identical inputs now has a different top-level SAID than it had before, because the block's contents changed. Nothing already issued changes shape -- heti never filled the slot, so no credential with a filled `a.d` exists to be invalidated -- and heti is unreleased, so the population is empty for the reason tick 2g43 already relies on. A second tradeoff is narrower: heti now reads the schema's SHAPE to decide what to build in a second key, deepening the dependency @8znj834r accepted, and a schema whose attribute arm is structured unusually gets no `d` rather than a wrong one.
          children:

            Preserve supplied nested blocks in fixed-expanded schemas = decision:
              id: gzugsvai
              why: >-
                Sam's SEDI Core and Residence 0.1.0 schemas require each nested claim as an
                expanded object with its own d and u. Compactor derives the correct SAIDs from
                those caller-supplied blocks, but _saidified reconstructed only sub-blocks
                whose schemas also offered a compact string arm, leaving the others as bare
                SAIDs. The resulting credential has Sam's top-level SAID and still fails its
                own schema before issuance. Reconstruct every caller-supplied nested mapping
                carrying a d, as well as the schema-declared compactable blocks, from the
                fork's Compactor leaves. Rejected bypassing Registry.issue for these schemas:
                their fixed-expanded shape is valid and a live Core must be issuable through
                the same validated, anchored verb as other credentials. A schema that forbids
                the reconstructed object still refuses at the existing pre-anchor validation.

                CORRECTION (PR #13, round 2): the caller's value cannot confer SAID semantics.
                The runtime d scan above included ordinary application objects, contradicting
                _inner's schema boundary. Select Sam's fixed-expanded blocks from their
                declaration (an object requiring d, u and value) alongside the two-arm blocks.
                Refuse an undeclared nested d by name before Compactor: the pinned fork regards
                every nested d as a SAID regardless of schema, so allowing an application d
                would put bytes on the wire that the credential SAID does not commit to. This
                refusal is the safe limit until the wire compactor can distinguish them.
        verify_acdc judges a chain as of recorded TEL positions, under a caller-chosen rule = decision:
          nid: 5lt7thzh
          why: >-
            verify_acdc can judge a credential and the chain it rests on as each link stood at a recorded position rather than at its presented head (tick 5knv, why-acdc G15). It gains `as_of`, a mapping from each registry-backed link's credential SAID to a position in that link's own TEL, given as a sequence number or a TEL event SAID exactly as @nh3txp's KEL `as_of` is, and `rule`, the chain-validity rule. Every verdict now carries `links`, one record per registry-backed credential it judged (the near node and every walked far node): its registry, the sn and SAID of the TEL event it was judged at, that event's state, and that event's `dt`. `verdict.as_of` is that mapping, so a caller who accepted an act can store it and re-judge the act later with the same chain positions, which is the reuse G16 (tick 5aiq) needs. The guardianship case is the acceptance test: a guardian's act verifies as of its recorded positions after the guardianship is revoked, while a new act by the same guardian refuses.


            POSITIONS DECIDE, NOT CLOCKS (2026-10-12, Daniel, Q-X20Z option c). A guardianship is revoked in the appointing issuer's TEL and anchored in that issuer's KEL, while the guardian acts in its own KEL. No signed data orders two KELs against each other, so "revoked before the act" has no meaning from KERI evidence alone once a chain crosses issuers, which every guardianship chain does. Positions recorded when the act was accepted give it one: they are what the accepting verifier actually saw. Rejected deciding by the issuers' TEL `dt` against the act's `dt`: each `dt` is its writer's unverified claim, the fork checks none of them (a backdated revocation passes its `vet`), and the fork's own time-addressed `vetBinds(cutoff=)` inherits exactly that weakness, so heti does not build on it. A wall-clock `as_of` therefore still refuses, as the KEL one does (@nh3txp's TEMPORAL ADDRESSING). The `dt`s are still REPORTED: each link record carries its judged event's `dt`, and `subsequent` lists the presented TEL's events past the judged position with their states and `dt`s, so a caller asking "was the guardianship revoked before the act" sees "revoked at sn 2, its issuer asserts dt=…" and decides under its own policy whose clock to believe. Report, never decide, is @3t2th0fp's honesty applied to time.


            THE RULE IS A PARAMETER BECAUSE THE SPEC SAYS IT IS EGF-DEPENDENT (ACDC spec-body.md:1112: "The actual logic for interpreting the validity of a set of chained or treed ACDCs is EGF-dependent", and timeliness logic for links revoked after issuance likewise). heti ships two rules and hardcodes neither. `AT_ACT` judges every link at its `as_of` position: the act stands if its chain stood when it was accepted. `CURRENT` judges every link at its presented head, which is today's behaviour and keripy's reference verifier's (verifying.py raises RevokedChainError for any link revoked now). `CURRENT` is the default when `as_of` is omitted, so no existing caller changes meaning; `AT_ACT` is the default when it is given. A rule is a callable taking keywords only, `rule(said=, near=, entry=)` per heti's keyword-only surface, answering, per link, which position to judge it at: the entry itself, another position, or `HEAD`; `None` means it has no position to offer and refuses as `e.input.missing.asof.f` rather than quietly judging the head. A rule is thereby open, so an EGF needing something else (near node now, far nodes at the act) supplies its own without heti growing a third enum value. The operator lattice (@7x58x34w) is unchanged: a rule chooses each link's standing, the fork's edging combines them.


            PRESENTED EVIDENCE MUST REACH THE POSITION (2026-10-12, Daniel, Q-FH8E). A presenter can cut a TEL short before its revocation (tick 6h4x), so an as-of judgment must not let the presenter choose how much history exists. Under `AT_ACT` every registry-backed link needs an `as_of` entry, and its presented TEL must contain the named event: an sn past the presented head, or a SAID no presented event carries, refuses as `e.input.missing.evidence.asof.f`, permanent, rather than judging whatever prefix arrived. `verdict.as_of` records event SAIDs rather than sequence numbers, because a SAID names one event and an sn names a slot. More entries than a walk can have links (one near node plus the far-node limit) refuse as `e.input.range.asof.f` before any is read, per @43yrwwmz. A link with no entry refuses (`e.input.missing.asof.f`) rather than falling back to its head, because a mixed judgment would answer neither question. An entry naming a credential the walk never reached refuses as unneeded (`e.input.format.asof.unneeded.f`), the same flood door @7x58x34w closes for far nodes. Fetching the far TEL from the Observer when presented evidence falls short is deliberately not part of this cut; it refuses instead, which is the fail-closed side.


            THE ACT IS AN ANCHOR, TESTED WITH THE WARD AUTHORIZATION (2026-10-12, Daniel, Q-PYHS). "The act" is the near credential; its own TEL position is one entry of `as_of` like any other, so the guardian's authorization is judged as it stood too, and a later revocation of the authorization itself does not reach back either. The tests use SEDI's ward authorization because heti already walks that graph (_ward_bindings). Key state needs no separate as-of: a registry-backed or direct credential is verified through seals anchored in its issuer's KEL, which a later rotation does not disturb, and a regression test pins that (SEDI-KMS-04; Utah 63A-12-117(2)(b) archival authenticity).


            FOREIGN SECURITY REVIEW (2026-10-12, codex and gemini over the diff; gemini SOUND, codex WRONG with six findings). Four were fixed. The later events are reported only after the whole presented chain vets against the issuer's KEL, so nothing a presenter appends past the position reaches `subsequent`. That tail is vetted as a chain and not bound to the judged credential, because in a registry several credentials share, a sibling's later event at the head must not overturn a judgment the selected prefix already bound (finding 1). A sequence number cannot position a credential carrying no `rd`, since it would name a slot in whichever registry the presenter chose, so it refuses as `e.input.format.asof.position.f` and only an event SAID positions such a credential (finding 2). Each `subsequent` entry names the credential its event commits to, so a sibling's revocation is never read as this credential's (finding 4). A link's `dt` is read from the judged event itself, not from the fork's record, whose stamp after blinded churn belongs to an earlier event (finding 5). Two predate this change and are ticked rather than fixed here: a near credential whose state is neither issued nor revoked still passes (tick 2lbg), and registry evidence parses in time quadratic in its event count (tick 2uyl).

            What this does NOT do: prove when anything happened in wall time, detect a backdated `dt` (the anchor-order bound from the 2026-10-11 session is not built), or re-check a credential accepted before a key-theft recovery, which is G16's on top of this API. Tradeoff: a verifier that wants to re-judge an act later must persist `verdict.as_of`; heti does not store verdicts for it, because retention keeps evidence, never verdicts.
          children:
            Judging at the head refuses when the issuer's KEL seals registry events the presenter withheld = decision:
              nid: 3rgwvpsj
              why: >-
                Closes tick 4plr (kcs sedi-1 case ACDC-0132), approved by Daniel 2026-10-20 (Q-YRDX). Under CURRENT the presented TEL head stands in for the registry's current state, and nothing checked that it was the head. A presenter could stop the chain before a revoking bup, and since every update is blinded, the shorter chain vetted cleanly and the credential came back issued. The issuer's own KEL is the evidence that exposes it: heti seals every registry event as {i: regid, s, d} (@7wd9j4m4, registries._tel_seal), so a standing event in the issuer's KEL whose seal names this registry and whose d is no presented event is an update the verdict did not account for. THE RULE: when a link is judged at the presented head, any such seal refuses with REGISTRY_WITHHELD (e.input.missing.evidence.registry.f), near node and far nodes alike, since a revoked far node hidden the same way is the same hole one edge away. Chose a missing-input code because the withheld update is unseen, not shown to be a revocation: sedi-1's registry-evidence choice grades it incomplete, never valid, and the kcs heti adapter grades e.input.missing as incomplete. Judged only at the head: an as_of position (@5lt7thzh) asks how a link stood at a recorded event, and later events do not change that answer, so withholding them there is not a defect. Only standing KEL events count, read as _seals already reads them, so a superseded seal from a recovered run is not a withheld update. Matching by the seal's i is a hint the issuer writes, and the attacker here is the presenter, not the issuer; a seal written as a bare digest or without i cannot be tied to a registry, so it is not counted as a withheld update; but an issuer that anchors the PRESENTED events that way could anchor a revocation that way too, so a chain any of whose own events lacks an {i, s, d} anchor refuses as REGISTRY_SEALS_UNTIED (e.input.missing.evidence.registry.seal.f) rather than passing at its head (codex's hostile pass on bakobo/heti#63, 2026-10-20). Rejected counting every untied seal as possibly withheld: every directly issued credential is sealed as a bare {d}, so that would refuse every issuer that also issues directly. The check reads the KEL as observed under the caller's recency, so an update anchored after that observation is invisible here, which is recency's question and not this one. Tradeoff: an honest holder carrying a stale TEL, one that predates a churn or a revocation, is now refused until it refreshes its chain, which is the price of a verdict that is never valid over evidence it did not see.
        A key-theft recovery reaches back to what the stolen key anchored, and only that = decision:
          nid: 79mnwny6
          why: >-
            A verifier that accepted a credential before its issuer recovered from a key theft learns, by verifying it again, whether the recovery took its anchor away (tick 5aiq, why-acdc G16). The scenario: a thief holding the issuer's current signing key anchors credential X in interaction events; the controller, holding the pre-rotated next keys the thief does not, publishes a rotation at the first stolen sequence number, which KERI's superseding rule lets replace every interaction after the last establishment event (spec-body.md, §Superseding Recovery). X's anchor is then in no event the issuer's key history stands on. Credentials anchored before the compromise point are untouched, because the recovery chains from them.


            WHAT HETI DID BEFORE THIS NODE, MEASURED (2026-10-12, recorded in tick 5aiq before any change). After the recovery the verifier refused X, but by calling the issuer duplicitous, and refused the issuer's honest pre-compromise credentials with the same code. Re-gathering re-delivers the superseded interaction, which keripy already holds in its key-event index under the recovery; keripy files the re-delivery in its likely-duplicitous escrow, and both of heti's duplicity readers, `Lockbox._established` and the consume half's `_forks`, read any escrow entry as a fork. @d6gxvs's re-ask in reversed order does not reconcile it, because both orders re-deliver: the consume half refused a recovered history served whole by two sources, which is what two witnesses serve. So every lawful recovery seen through more than one answer made its controller untrustworthy to heti, which inverts what recovery is for.


            A RE-DELIVERED SUPERSEDED EVENT IS NOT A SECOND FUTURE. An escrowed event whose SAID keripy already holds in the key-event index at the same sequence number was first seen and accepted there, and is no longer authoritative only because keripy's own superseding rule accepted a recovery over it; its return is a copy, not a fork. Both duplicity readers now set such entries aside, and every other escrow entry still refuses, so the change cannot make a genuine fork pass: an event reaches that index only by keripy accepting it, and a second event at the same place becomes authoritative only through keripy's superseding rules. keripy stays the only interpreter of what supersedes what, which is @d6gxvs's constraint. Rejected re-replaying the escrowed event in a scratch store to ask keripy again, which the consume half can do with its segments but the lockbox cannot: the escrow keeps the controller's signatures and not the witness receipts, so a replay would leave a genuine competing event unaccepted for want of receipts and read the fork as reconciled, which fails open. Not closed: a source that serves only the authoritative branch before another serves the superseded interaction still leaves an escrow entry this rule does not recognise, and the lockbox, which has no segments to reverse, refuses it as duplicity (tick 54rp).


            AN ANCHOR THE RECOVERY SUPERSEDED REFUSES PERMANENTLY, BY NAME. When no authoritative event of the issuer's key history seals a presented registry event or a direct credential, heti looks among the events that history has superseded: an entry in the key-event index that is not the last at its sequence number, or any entry beyond the current sequence number, where a superseded run's later interactions remain. A seal found only there refuses as `e.state.conflict.anchor.superseded.f`, permanent, naming the registry event and the superseded key event. Before this node it was `e.state.pending.anchor.r`, retryable, which told a verifier to wait for an anchor that can never arrive, because KERI never reinstates a superseded event. Matching is by digest, as the fork's own `vetAnchor` matches. The refusal is about the anchor, not the credential's content: only the issuer anchoring the same registry event again in its current history could restore it, and then the ordinary path verifies it.


            THE RE-CHECK IS VERIFY_ACDC AGAIN, WITH OR WITHOUT AS_OF. Every verify gathers the issuer's key history afresh (@5j6lwe52), so the recovery reaches the second call without a new verb, and heti still stores no verdicts. `as_of` (@5lt7thzh) addresses registry positions, not key-history positions, and it does not shelter X: a later revocation leaves an act standing as of its positions, but a theft means the act was never the issuer's, so the superseded anchor refuses under `AT_ACT` exactly as under `CURRENT`. Far nodes and the near node share the check, since both reach the same anchor translation.


            FOREIGN SECURITY REVIEW (2026-10-13; codex WRONG with two findings, both fixed; the gemini seat SOUND on the revision). Neither found a way past the duplicity check: keripy writes an event into its key-event index only after validating it, and files a second event at an occupied place in the escrow without indexing it, so the copy rule covers only what keripy itself accepted and then superseded. Finding 1: a refusal issued from stored evidence, which `_observe` permits within the caller's recency when a gather fails, could call an anchor permanently gone after the issuer had already anchored the event again. The superseded refusal is therefore issued only when the issuer's key history was gathered fresh by this call; from stored evidence the refusal stays `e.state.pending.anchor.r`, retryable. Finding 2: checking each presented registry event by its own walk of the issuer's key history let a presenter multiply work by the length of a fabricated chain. The history is now walked once per refusal, collecting standing and superseded seal digests together. The audit for naive readers also found `verify_nonce_seal`, which walked keripy's last event at every sequence number and so still met a thief's interactions above the recovered head; it now stops at the head, and a test pins a thief-sealed challenge refusing after the recovery.


            What this does NOT do. A signed, unanchored ACDC (`verify_signed_acdc`) carries a signature by the establishment event's keys and no anchor, so a thief's signature and the controller's are the same bytes and no recovery can tell them apart; its verdict's `current_establishment` is the only signal (tick 2h4w). A thief's event appended to an honest registry leaves that registry's full presented TEL refusing, now permanently, for every credential in it, including the Observer-sourced path; a holder's chain as it stood at issuance still verifies (tick 6r44). Tradeoff: a verifier must verify again to learn of a recovery; heti does not push it.

    PAP is prove-side only; the verify path never touches it = decision:
      id: n3q7vx
      why: >
        PAP support is a prove-side concern only — a choreography responder in the PAP "Agent" role, signing its
        own envelopes and carrying the principal's signature as inner payload; the verify path never
        speaks PAP. Chose to keep PAP off the verify path because a verifier consuming the resulting
        KEL/TEL/ACDC checks KERI-native artifacts with no PAP-specific infrastructure, so coupling verify
        to PAP would add a dependency that buys nothing. Tradeoff: prove and verify share the ephemeral
        and anchored bundles but diverge in the choreographies.

    Python with uv is the single tool surface = decision:
      id: d5r7mk
      why: >
        heti is written in Python and uv is the single tool for the virtualenv, install/locking, tests,
        and running. Chose Python because every consumer (imbu, stewards, cesrview) and the keripy
        substrate are Python and interop is in-process, not over the wire; chose uv over pip+venv for
        reproducible locking and one command surface across dev/test/run. Tradeoff: none material.

    Strict TDD at 100% branch coverage of new code, enforced in CI = decision:
      id: g7t4mp
      why: >
        heti follows strict TDD with 100% branch coverage of new code, enforced by a CI gate, tests
        written before or alongside implementation. Chose 100% BRANCH (not line) coverage enforced by the
        gate because heti is security substrate whose unhappy paths (an invalid signature, stale
        revocation, missing evidence) are the point, and an untested branch there is a latent fail-open
        bug; any gap requires an approved deviation node (methodology §7). Tradeoff: higher up-front test
        cost, accepted for a substrate the whole ecosystem trusts.
      children:

        The adversarial scenario builder ships as a public heti.testing package = decision:
          id: 4zqk7d
          why: >
            The fixtures that exercise anchored verification are a PUBLIC package, heti.testing, from the
            first commit — not private test support to be promoted later. Chose that because imbu and other consumers
            will both consume it shortly: each needs to test its own verification paths against adversarial
            evidence (forked KELs, forged receipts, withheld rotations), and each would otherwise re-derive
            a KEL mutation kit, which is exactly the duplication @q4m7tk exists to prevent. Rejected the
            gate pattern @r5w4np uses for the keystore-free surface — hold the polished public form until a
            first real consumer is concrete — because there the consumer was hypothetical, whereas here two
            are named, so YAGNI does not apply.
            The design constraint that makes publishing safe: heti.testing builds valid material with
            keripy's own Habery/eventing and reaches adversarial cases by applying named MUTATION operators
            to it, never by hand-rolling events. A hand-rolled builder would be a second implementation of
            KERI event construction, and any bug it shared with heti's verifier would hide in both;
            mutation keeps exactly one implementation in play. Rejected generating adversarial material
            directly for the control it would offer, on the same reasoning @h4s6tz used to refuse owning a
            signature-base builder: the control buys precisely the divergence-from-reference risk worth
            avoiding.
            Consequences: heti.testing is API to be maintained and versioned like any other public
            surface, and must not become a place where test-only conveniences accumulate that consumers
            then depend on. It sits above both bundles and may import either, so the import-boundary tests
            have to know it belongs to neither. Tradeoff: publishing test infrastructure at v0.0.0 commits
            heti to its shape before heti's own suite has finished exercising it.
          children:

            heti.testing's publication is held until Evidence has settled = decision:
              id: gsjd5k
              why: >
                WHEN the kit is published, and nothing else about it: it is still API-shaped, still
                built by mutating keripy-produced baselines, still owed to imbu and other consumers. Publishing on
                day one is tempting because two consumers are NAMED rather than hypothetical, and that
                is not enough — the demand is still future tense, and the shapes publication would have
                frozen then — Evidence, Source,
                KeyState — are exactly the ones this review revised (@4ixjgb, @tynop7, @vky5rj). Shipping
                first would have turned every one of those revisions into a breaking change for two
                repos, which is the exposure the review existed to prevent; its own tradeoff line
                predicted this and underestimated it.
                So the kit is built now, to the same standard, and published once Evidence has settled
                (tick 3bw7). Chose a property rather than a date or a version as the trigger because that
                is what the risk actually tracks. The falsifier is concrete and near: an imbu or another consumer
                test someone needs before then and cannot write without the kit — publish at that point,
                because the duplication @q4m7tk exists to prevent outweighs a shape that is nearly
                settled. Tradeoff: imbu and other consumers may each write a stopgap fixture meanwhile, which is
                that same duplication, accepted for a shorter window than the breakage would have run.

        Three conventional line classes may be excluded from coverage by a pragma = deviation:
          nid: 2l8n5g9x
          deviates-from: g7t4mp
          scope: >-
            A '# pragma: no cover' comment is permitted on exactly three kinds of line, and on nothing
            else: a module's own 'if __name__ == "__main__":' guard, an 'if TYPE_CHECKING:' block, and a
            __repr__ that exists for debugging. Each pragma carries a short reason after a dash. The four
            sites at approval were observer/__main__.py (the guard), coia.py (__repr__), tui/pill.py and
            tui/session.py (TYPE_CHECKING).
          approved-by: Daniel Hardman, 2026-10-01
          why: >-
            Exempts exactly three conventional classes of line from the 100% branch gate, each of which no test can usefully execute: an 'if __name__ == "__main__":' guard on a module that is also importable, whose body only calls a function the suite already drives; an 'if TYPE_CHECKING:' block, which is false at run time by definition and exists so annotations can name a type without importing it; and a __repr__ that is a debugging affordance, not part of any contract a caller relies on. Testing any of them would add a test that asserts nothing a reader cares about, or (for TYPE_CHECKING) would require the very import the block exists to avoid. Rejected moving the rules to [tool.coverage.report] exclude_lines: a configured pattern exempts every future match silently, whereas a pragma at the site makes each use visible in review and greppable, and this node bounds what may carry one. Rejected testing them anyway: the gate exists to catch untested unhappy paths in security substrate, and none of these classes is a path. Tradeoff: a reviewer must check each new pragma against this node's three classes rather than trusting the gate; a pragma on anything else is a defect.
        A two-week mutation-testing pilot measures what branch coverage cannot = decision:
          nid: 83en78df
          why: >-
            Reviews keep finding significant defects in code the 100% branch gate already covers, because coverage shows a line ran and not that any test would notice it being wrong; mutation testing measures the second. Chose a bounded PILOT rather than adopting it as a gate: from 2026-10-06 to 2026-10-25, .github/workflows/mutation.yml runs mutmut nightly (and on dispatch, never on push or PR) over only the modules main changed in the previous seven days, inside a 300-minute budget, and never fails on survivors, only on a broken harness. Chose to TICK only behavioural survivors and COUNT the rest: a survivor whose mutation changes nothing but the text of a message literal (an exception constructor in a raise, print, logging, warnings.warn) is string-only and counted; anything else, including any string the classifier cannot trace to such a sink, is behavioural and becomes a debt tick for a person to triage, because a gap wrongly hidden costs more than a tick someone closes. SUNSET: the scheduled trigger skips itself after 2026-10-25, and tools/mutation/pilot-review mails one evaluation from 2026-10-19 covering real gaps found, cost against the budget, noise, and whether to roll out to other Bakobo repos; adoption beyond the pilot is a separate decision that review informs. Rejected running it on pull requests: survivors in a two-week measurement are not a verdict on a change, and a run takes hours. Rejected a mutation-score threshold: there is no baseline yet to set one from. Tradeoff: two weeks of nightly CI minutes and a triage queue, accepted to learn whether the gate is hiding test gaps.
          children:
            The pilot ends early; mutation testing moves to bakobo/mutate, run locally on demand = decision:
              nid: 6x8dfvlv
              why: >-
                Evaluated on 2026-10-14, eleven days early, after the nightly job failed twice. Every heti night ran out of its 300-minute budget having checked 23-32% of its mutants, re-tested the same leading slice each night (three nights over one module set were one night of data), was killed outright twice by the hosted runner at the same point, and billed about five runner-hours a night; utina had nothing to mutate after 10-08; nothing was triaged, so the pilot could not answer its own question. A 50-survivor triage answered it instead: 13 real test gaps (12 distinct, filed as mutation-survivor ticks), 28 weak, 8 equivalent, 1 harness artefact; 11 of the 13 in the logic class, and all 10 survivors inside raise arguments merely diagnostic. So the measurement is worth keeping and the hosted nightly job is not. Chose to move the tool to its own public repo, bakobo/mutate, run on a developer box where mutmut's per-function cache persists, with a weekly sweep that keeps one mutation-stale tick open in this ledger while landed changes are unmutated; heti keeps only its [tool.mutmut] and [tool.mutation] configuration and mutmut in its dev group. Rejected keeping the scripts here: utina carried an identical copy, whose error codes duplicated these (tick 64az). Declares the TUI's console writes as message sinks, since most string-literal survivors were prose written to the terminal. Tradeoff: results exist only where someone runs the tool.
    'heti grows an interactive surface: the heti REPL, a subproject of the library = decision':
      nid: 33ccysjl
      why: >-
        A lockbox is storage and never an interface (glossary); the interface is this TUI. It lives at src/heti/tui/ behind a [tui] extra so the base install stays library-only — agent frameworks drive the same library surface headlessly, and every TUI capability must land as library surface first, so the screen is the oracle that proves the API rather than a place logic hides. Rejected a sibling repo: it would duplicate release and test machinery for a consumer whose whole job is to exercise this library's surface, and the first real external consumer that @r5w4np's polish gate waits for should sit where it applies pressure. Rejected a coined command name: the library's own name is discoverable and mints no term.
      children:
        The REPL is flow-mode, never an alternate-screen app = decision:
          nid: 8jyhsvdd
          why: >-
            Copy and paste is a requirement of this surface, and terminal-native selection dies in an alternate screen; scrollback is also the audit trail of a session whose acts are consequential. prompt_toolkit supplies the input line (history, completion, editing) and rich the rendering. Rejected a Textual full-screen app: it would need OSC52 or built-in selection to give back what it took away, and it forfeits scrollback. Rejected hand-rolled readline: utina proved that pattern for a demo CLI, but a surface where a person mints keys and admits credentials earns real line editing.
        'Two vocabulary registers, never mixed: the UI says identifier, contact, alias = decision':
          nid: 02hdrsrn
          why: >-
            Daniel's adjudication 2026-08-16, after two rounds of the orchestrator conflating them. Facet is an esoteric concept from identity theory and AID is its theory-register identifier term; users have IDENTIFIERS (one per facet, and the word facet never reaches them) and CONTACTS — an identifier for which OOBI resolution has occurred, another party's by construction and one's own once it has resolvable OOBIs. Alias stays the user word it always was. So the commands are identifiers (own) and contacts (resolved-OOBI entries, own included and marked), and no UI text contains facet or AID. API type names are unaffected: the register split is exactly what makes both vocabularies right in their own layer, rather than forcing one to serve two readers. The glossary carries contact and the amended facet entry. Rejected naming the listing command facets: it is a category error wearing a synonym's clothes.
          children:
            The symbolic code is the join between registers; the TUI rewords, the library does not soften = decision:
              nid: 7m9fhpy5
              why: >-
                Daniel's adjudication 2026-08-16, stated as a general truism of software rather than a heti ruling: a UI communicates in the user register, low-level errors may be reworded, and what makes that possible is a consistent error code underneath. So heti's error prose stays developer-facing and unchanged — no committed-surface churn, no other consumer disturbed — and heti.tui carries a rewording table keyed by code, structured per code as title, detail and hint because that is the same seam a localization catalog would use. An unknown code degrades to the library sentence rather than failing, and the person-reachable codes are covered by a test so a newly-surfaced refusal cannot reach a screen untranslated. Rejected accepting theory-register prose on screens: the register rule would break at exactly the moment a person is confused. Rejected rewording the library's own errors: that is a commitment change for every consumer, and it would leave developers reading prose written for somebody else. The standard now records this generally at dev/standards/error-handling.md.
        The TUI renders identifiers under corpus posture, with three standing conditions = decision:
          nid: 79hc8zgy
          why: >-
            Daniel's adjudication 2026-08-15: recognition channels on. His stated reason was that malware able to read a TUI screen already holds admin, but that is not what wild posture guards: the threat is a remote counterparty grinding a vanity identifier whose recognition cues mimic a known contact's, which needs no host access at all. Corpus posture is right for a different reason — in a lockbox-backed TUI the eye locates and recognizes among entries the store already binds byte-exactly, while the machine judges equality. Three conditions keep that sound: no screen invites an equality judgment on recognition cues; the ceremony clearing the unverified flag is a full-value comparison over an out-of-band channel; and cues stay cell-aligned and domain-separated per the entviz spec so shown characters always match the expanded view. A party is named by its COIA alias, never a truncated identifier, and the full value appears on its own line via whois, the single expand affordance. Doctrine imported from utina @clcoia and @cldspl and from entviz-js pill-design.md sections 2.1 and 3.3.
          children:
            The pill comes from entviz-py through a structured seam, imported lazily = decision:
              nid: 3fty6c8l
              why: >-
                Channel derivations — normalization, fingerprint, cell alignment, palette — must stay single-sourced in the entviz project rather than re-derived here, so heti consumes entviz.terminal (first shipped in 0.18.1; the module is absent from 0.18.0, which makes that floor a correctness constraint rather than a preference). The seam returns structured spans plus a printable width, because an escape has width in bytes and none on screen, so a host laying out columns must measure without stripping escapes. Colour has two rungs, 256 and none — truecolor is unsupported on the target terminal by measurement, not taste — and capability detection stays the host's. The import is lazy and confined to one module because a base install carries no entviz and heti --help must still answer; its absence becomes a refusal naming the install command, never a traceback. The pill sits second in a listing, after the alias, because a column is padded to its widest cell and a pill in the last column would make the reported width decorative.
            The uncolored rung is a substitution, not the painted rung with its escapes removed = decision:
              id: j8j0tlw0
              why: >-
                entviz 0.18.3 made ansi(color="none") swap glyphs rather than merely drop escapes: the four-glyph prefix and the separators come back as braille that carries what colour would otherwise have said — which band is which palette colour, which entry is the background, and each separator's colour pair — because a braille cell is 256 code points where a block glyph is nine (entviz docs/terminal-pill.md section 4.3). heti's suite rested on strip_ansi(colored) == plain, a property that had been true and was never promised; entviz's own section 4.3 had disclaimed glyph stability before heti relied on it, and its test_both_rungs_print_the_same_width already quoted the disclaimer while assert_plain_parity and test_the_uncolored_rung_is_the_plain_form_exactly assumed the opposite. RESTATED, NOT RESTORED. What section 4.3 actually promises is printable width, so that is what parity now asserts across the rungs, plus the two things the old property was really guarding: the uncolored form carries no escapes at all, and the two renderings agree everywhere outside the pill. EVERY SCREEN EXPECTATION NAMES ITS RUNG. A test comparing an uncolored screen now builds its expectation with ansi(pill(value), color="none") rather than Pill.plain — .plain is the painted rung's text, and using it as the uncolored expectation was a coincidence that read like a contract. The expectations still come from entviz rather than from a literal or from heti's own paint(), because the pill is entviz's rendering and asserting it against heti's wrapper would only prove heti agrees with itself. THE SCRUB RESIDUE CHECK GAINS THE BRAILLE RANGE, since a transcript renders uncolored and an unnamed value now leaves braille where it left blocks; the frozenset of block characters would have gone silently blind, which is the precise defect its own docstring says it was written after hitting once already. The entviz floor moves to 0.18.3 on the same footing as the 0.18.1 floor before it — a correctness constraint, because the screens assert against the substituting rung and an older entviz would fail them. Recorded because a suite-wide expectation change looks like churn in a diff, and the reason it is not churn is that the property being replaced was never guaranteed.
            Untrusted text is filtered twice before a person reads it, and a fitness test keeps it that way = decision:
              nid: 6d6dklg8
              why: >-
                Found by the 2026-08-16 review panel as SEC-F1, and it was not a missed idea: docs/tui-design.md section 4 already required that attacker-influenced text be normalized before echo, never render control characters, and be length-capped. The requirement was adjudicated, written in enforceable words, and silently not built — the failure this methodology names adjudicated-requirement-never-implemented, caught here by a panel rather than by a user. What reaches a screen from outside is wider than aliases: a schema's title and description are lifted verbatim from fetched JSON, and ACDC attribute values, OOBI URLs and restored aliases are all somebody else's text. An ESC or OSC sequence in any of them can rewrite the authoritative standing line, forge the marker that says a contact is confirmed, or take the clipboard by OSC-52 — which would defeat the confirm ceremony this whole display doctrine rests on, since a person comparing a full value is exactly who an attacker wants to lie to. TWO LAYERS, because they fail differently. The SINK is the console itself: both streams are wrapped so that only the SGR sequences this surface actually emits survive, which means a screen that forgets the field rule still cannot emit a cursor move or an OSC. The FIELD rule adds what a sink cannot — a field is one line, so newlines go, and free text is bounded at 200 characters with the truncation visible, which is about two and a half rows of an eighty-column terminal: enough for any honest title and short enough that no single field can scroll the standing line out of view. A FITNESS TEST walks the AST of every screen module and fails on an untrusted field read that is not inside the filter, and equally on an exemption that has gone stale, so the rule is inherited by screens nobody has written yet rather than remembered by whoever writes them. WHAT IS STRIPPED IS INSTRUCTIONS, NOT LANGUAGE: control and format characters go, including the bidi overrides that make Trojan-Source attacks, and every script, unassigned and private-use codepoint stays, because those draw a glyph or a tofu and are not commands. Stripped rather than substituted, since a substituted space would forge a word boundary and turn un-backspace-confirmed into two innocent words. The cost is deliberate and recorded: dropping format characters costs the zero-width joiners a few scripts and emoji sequences want, and an invisible character in an alias is worse on a surface whose job is recognition.
              children:
                A joiner is licensed by position, so a script keeps what its orthography requires = decision:
                  nid: 9ujlumpc
                  why: >-
                    @6d6dklg8's filter strips every format character, and @26oz recorded the cost as taken deliberately rather than overlooked: ZWJ and ZWNJ are what Sinhala, Devanagari, Malayalam, Persian and Urdu spell words with, and stripping them mangles those scripts on every screen. The trade was recognition over shaping, and it was right, because two aliases a person cannot tell apart is a security failure on a surface whose whole job is recognition while a shaping artifact is cosmetic. THE TRADE IS NO LONGER NECESSARY, because the COIA v2 port brought the line with it. RFC 5892's CONTEXTJ rule, which §5.1 adopts, says exactly where a joiner is orthographically required -- after a virama, or between two Arabic letters -- and heti now carries those tables. So the filter licenses a joiner BY POSITION rather than by field kind, and coia publishes joiner_licensed for the display layer to ask. THE SECURITY PROPERTY IS UNCHANGED, which is the point: the homograph channel is a bare joiner between two Latin letters, and a Latin letter is neither a virama nor Arabic, so that case still goes. Every bidi override still goes too, since no orthography requires one. What stops being collateral damage is five writing systems. @26oz proposed a different resolution -- filter per FIELD KIND, keeping format characters out of aliases and allowing them in prose -- and that is rejected. It needs the filter to know what it is looking at, which it does not and would have to be told by every caller; it would leave a homograph reachable in any field somebody later decided was prose; and it answers a narrower question than position does, since a joiner is wrong between Latin letters in a description too. EMOJI ARE NOT FIXED AND THAT IS DELIBERATE. A family emoji is joined by ZWJ between pictographs, which no orthography licenses. Python's unicodedata exposes no Extended_Pictographic predicate, so the only cheap approximation is the symbol category, which would let a joiner through between any two symbols -- a wider hole than the cosmetic loss is worth. A test records that the sequence still comes apart, so the next person meets the decision rather than the surprise.
            The whois screens show the value once = decision:
              nid: 52lcyt3r
              why: >-
                docs/tui-design.md section 4 adjudicated on 2026-08-16 that whois prints BOTH entviz's whois line and a bare value line, on the grounds that the whois line's glyph prefix is caught by a whole-line drag, and that a base64url value contains - and _, which terminals disagree about as word boundaries -- so without the bare line there would be no dependable copy path. Daniel refuted the premise on 2026-08-22, having now seen the result: nobody copies by selecting a whole line, they double-click or drag the text itself. Neither mechanism picks the prefix up, because a space already separates it from the value; and the word-boundary hazard, which is real, hits the bare line exactly as hard as it hits the whois line, so the second row never fixed it. Whole-line selection was the only mechanism the extra row helped, and it is not one anybody uses. THE SCREENS PRINT THE WHOIS LINE AND NOTHING ELSE, at _identifier_lines, the schema screen, the credential screen and _whois_screen. Seven rows across five files under tests/tui pin the two-line form and change with it, deliberately -- recorded here because a change that removes something the suite already exercises is how a working capability gets withdrawn on an argument, and the rows were found before the change rather than discovered by a red suite after it. Recorded also because the design document said 'adjudicated': whoever finds this later must be able to see that it was reopened on evidence and not forgotten. The paragraph in docs/tui-design.md is struck in the same commit; it was marked a two-way door, and this is the door swinging.
        The active identifier is REPL session state, and every act echoes the capacity it was performed in = decision:
          nid: 28psqnuh
          why: >-
            @3v6pr7st forbids heti defaulting facet selection, because which facet signs is the capacity the act is performed in and that is legally load-bearing. The TUI may hold an active one, because the person set it deliberately — and every act-performing command names the acting alias in its output, so the capacity in play is always on screen rather than remembered. Rejected requiring a facet argument on every command: that is the env-var statefulness whose failure vlei-qvi demonstrates, where QAR_AID_ALIAS is baked into each script and a second group silently targets the wrong identifier. The explicit form remains available as syntax; what is rejected is making it the only form.
        COIA lives in heti as display-only machinery, structurally quarantined = decision:
          nid: 9z0gf872
          why: >-
            Aliasing is core to how people meet identifiers rather than incidental to one application, and utina tick 6s25's own trigger — a second Bakobo component needing to render an identifier for a human — is met by this surface. heti.coia is stdlib-only and byte-preserves utina's semantics and its spec vectors, so one normalization implementation and one flag vocabulary serve both. Nothing under heti.anchored or heti.ephemeral may import it, enforced by AST inspection, because an alias must never enter committed bytes or influence evidence. Rejected leaving it in utina: divergent alias rendering across siblings would be its own confusion. Rejected extracting it to a repo of its own now: the second consumer has only just arrived and the third is speculative.
          children:
            heti maintains the COIA flags it can know = decision:
              nid: 7qcm7m6u
              why: >-
                @9z0gf872 puts COIA in heti as display-only machinery, structurally quarantined -- nothing under heti.anchored or heti.ephemeral may import it, AST-enforced, because an alias must never enter committed bytes or influence evidence. Inside that quarantine heti has had no opinion at all: it imports matches_alias, normalize and normalize_query and never create_alias or FLAG_MEANINGS, so an alias is whatever a person typed. commands.py records the standing position -- the doubt COIA's 0 flag carries is rendered 'as a word' instead -- which is right on a screen that can spend a sentence, and fails wherever an alias travels without one: a log line, a chat message, a column in somebody else's listing. HETI MAINTAINS THE 0 FLAG ON A RESOLVED CONTACT'S ALIAS, AND OFFERS TO DROP IT AT CONFIRM. This node fixes THAT the flag is maintained and never WHERE it sits: COIA v1 wrote flags as a prefix and v2 moves them to a comma-separated suffix, so the position follows the spec and changes without reopening this. Rejected warning instead of maintaining: every resolve yields an unconfirmed entry -- @6rhk39t8 has no code path that sets confirmed without a human act -- so a warning would fire on 100% of them and be tuned out within a day. The fact is not a guess; heti knows confirmed with certainty, which is exactly the case where maintaining a label is honest rather than presumptuous, and rename is the escape hatch either way. FOR SELF-ALIASES, ADVISE AND NEVER REFUSE: COIA's reflexive case takes the localized pronoun, so one's own identifier reads me-as-secretary, but who is the creator's own slot and a person driving several lockboxes has a real reason to put a name in it. THE OBJECTION THIS MUST ANSWER is that a maintained flag stops being a human's reminder and becomes machine-derived state, which COIA itself calls a dangerous antipattern to parse for meaning. What defuses it is @9z0gf872's own quarantine -- nothing in heti may read an alias to decide anything, and that is enforced structurally rather than remembered -- so the flag can warn a reader outside and can never become an input inside. IMPLEMENTATION WAITS ON COIA v2, which decides the position; the decision above does not wait, and is recorded now so the port implements a settled intent rather than reopening one.
              children:
                'heti owns the alias: who, role and scope are stored, and the string is rendered from them = decision':
                  nid: 8t5uez4y
                  why: >-
                    @7qcm7m6u put heti in charge of the flags and left the alias itself a free string a person types. That cannot carry the duties Daniel set on 2026-08-24 -- that heti guide people to notice flags, suggest the maintenance that would clear them, and teach the convention -- because all three need to know WHO an identifier is for, in WHAT ROLE, in WHAT CONTEXT, and need it long after creation. SO HETI STORES THE THREE PARTS AND RENDERS THE ALIAS FROM THEM. Two facts make this a requirement rather than a preference. COIA v2's flag registry section 0 says reflexive aliases are marked in the generator by the caller requesting the 'me' sentinel AND NOT BY STRING INSPECTION, and reflexivity is what decides whether the 0 flag may be written at all -- so an annotating heti would have to detect it by exactly the method the spec rejects. And a rename is uninterpretable without parts: Appendix D re-sets 0 when the evidence that justified clearing is withdrawn, of which a change of capacity is the canonical case, and given only a string heti cannot tell a fixed typo from a promotion, so it would have to re-flag every rename or ignore all of them and neither is honest. COIA anticipates this rather than resisting it -- section 4.1 says software often knows all three when it helps a user create or accept an identifier, and section 9 declines to require or forbid retaining the generation inputs. PARTLESS ALIASES REMAIN AND ARE NEVER REFUSED. Every alias in every existing lockbox has no parts, they cannot be back-derived by parsing (the antipattern section 1 names), and somebody who insists on calling something xyz lands in the same state by the same door -- so it is one tolerated degraded state rather than two mechanisms, and heti offers to fill the parts in rather than demanding them. A PARTLESS ALIAS MAY CARRY FLAGS IF AND ONLY IF THE PERSON PUT THEM THERE, and flags will edit them on request; heti never initiates a change on one and only offers one at the act that bears on it, so confirm on an entry hand-flagged 0 offers to drop the digit. Two edges follow: a partless label may contain a comma the person meant as punctuation, so a comma-suffix reads as flags only when what follows parses as digit groups, and when it does parse, section 6.3 requires surfacing anything unrecognized, so a label ending in a reserved digit draws a line asking whether a flag was meant -- the one place heti gets to teach the syntax without nagging. THE LANGUAGE IS ONE SETTING PER LOCKBOX rather than per entry. Rejected annotating a free string, which is @7qcm7m6u as written and cannot detect reflexivity or interpret a rename. Rejected refusing a label that is not COIA-shaped, which takes a person's own naming away to buy a conformance nobody asked for. TRADEOFF ACCEPTED: section 9 warns that an alias's regular structure yields relationship data to a backup, a sync, a crash report or a subpoena, and storing the parts makes that structure explicit rather than merely regular. The archive is encrypted (@0sp4ygs0) and the same content already sat in the alias in the clear, so what is new is the structure; it is accepted rather than solved.
                Both doors into the address book ask where the value came from, and confirmation stays one decision = decision:
                  nid: 7zqsgz78
                  why: >-
                    @7qcm7m6u rejected warning in favour of labelling because 'every resolve yields an unconfirmed entry ... so a warning would fire on 100% of them and be tuned out within a day', and an earlier plan read that clause as a reason never to ask at all. DANIEL FALSIFIED IT 2026-08-24: OtherFacet.confirmed is false because heti never asks, which is a fact about the implementation dressed as a fact about the world. A person who received an OOBI over a channel they already trust to be the party has performed the confirm ceremony out of band, in advance, and making them repeat it against a value those same people sent is ceremony for its own sake. COIA Appendix D anticipates this precisely: a generator MUST set 0 only when it CANNOT establish the assertion at creation, clearing is 'a creator decision, which MAY be automated by application policy', and the application must decide 'whether clearing is automatic on receipt of qualifying evidence, or requires explicit user confirmation'. @6rhk39t8's 'never automate the verification of the proof' is untouched, because a question a person answers is a human act and not an automation. BOTH DOORS ASK -- resolve and remember alike -- and remember's case is the stronger of the two, since resolve at least fetches and checks a signed endpoint designation while remember fetches nothing at all (@93zcwvcs), so how the value reached the person is the only evidence for it that will ever exist. Provenance is also at its freshest at that moment; a week later, at a maintenance screen, nobody remembers where the URL came from. THREE CONSTRAINTS ON THE QUESTION. It is NOT A Y/N: confirm's own reason, that y/n is what people answer without reading, applies with more force here, because a keystroke that clears the doubt is cheaper than the ceremony it stands in for and that is how a ceremony gets hollowed out. It asks about PROVENANCE, defaulting to an untrusted or public route, and records the ground the person names beside the decision -- so an absent 0 in a heti lockbox means something a later screen can state, rather than the bare nothing section 6.3 warns absence always is. And it asks about the ASSERTION rather than the transport, because Appendix D is strict that partial confirmation does not clear 0: a trusted channel establishes WHO and says nothing about whether they hold the capacity, unless the role and the scope came down the same channel. A command-line argument keeps scripted use and the demo from stopping at a prompt. CONFIRMATION IS NOT TRACKED PER COMPONENT (Daniel, 2026-08-25): one boolean and one digit, so 'unconfirmed' stays one word. Rejected tracking subject, capacity and context separately, which would let a screen say what specifically is still missing, at the cost of a state model three times the size for a distinction Appendix D already collapses by refusing to clear 0 on partial confirmation. The parts still decide WHEN to ask, since heti can see that a capacity moved rather than a typo being fixed.
                The five digits heti maintains, and the three it will not = decision:
                  nid: 9nk9w47r
                  why: >-
                    COIA v2's registry has ten digits and heti has honest evidence for five. IT MAINTAINS 0, 4, 6, 8 AND 9 AUTOMATICALLY ON A PARTED ALIAS, AND LEAVES 1, 5 AND 7 TO THE PERSON. Every automatic write is announced on the screen where it happens. 0 rests on OtherFacet.confirmed, a stored decision with exactly one writer (@6rhk39t8), now set from the provenance question rather than assumed false. 6 has one seam: @0xdmh6tv's temp-witness dies with the session, so an identifier minted against it is a test identifier by construction, and the flag turns a warning that scrolls away into a label that travels. 9 rests on the duplicity refusal heti.anchored.consume.resolve already raises, which OtherFacet.refresh's own docstring calls a finding about the CONTROLLER rather than a problem with the request -- the repo's settled position is what licenses writing a digit nothing can clear. 8 IS WRITTEN AT abandon AND ON AN OBSERVED NULL ROTATION, and its entire value is external: heti reads KeyState.abandoned fresh on every status, so inside heti the digit adds nothing at all, and section 6.5 would ordinarily forbid caching a derivable fact in a string. What justifies it is that retirement is terminal, so it cannot go stale in the direction that would mislead, and that abandoning is something a person did on purpose and the label should say so where the alias travels and the KEL does not. THE THREE HETI WILL NOT WRITE. heti mints no per-relationship AIDs, so 1 is an intent it cannot observe. No code path writes an alias from a counterparty's bytes -- checked across resolve, remember, rename, mint, multisig propose and multisig assemble -- so the 'accepted from another party' arm of 5 has nothing to fire on. Rejected setting 5 on restore, which Appendix D names explicitly: the archive is the whole home, the keys and the confirmed decisions travel inside it, and a person who opens it with their passcode holds the identifier in the only sense the flag is about, so the flag would fire on every alias in the box and mean nothing. 7 is a relationship decision by definition. All three stay reachable by hand through the flags command, which is where a person records what only they can know.
                  children:
                    Fitness is half protocol arithmetic and half local taste, and it owes a re-set policy = decision:
                      nid: 4dyjv053
                      why: >-
                        COIA v2 section 6.4 makes it MANDATORY that an implementation have a policy governing when the 4 flag is re-set, and deliberately supplies none, because the right policy depends on what an application inspects and how often. heti's is: FITNESS IS RE-EVALUATED WHENEVER KEY STATE IS READ FRESH; A WEAKNESS NAMED IN THE ACCEPTANCE RECORD DOES NOT RE-SET 4; A WEAKNESS THAT IS NOT IN IT DOES, AND THE SCREEN SAYS WHICH ONE. What heti can judge from key state it already reads: witness count and toad; whether a designated witness has no known endpoint or has stopped answering; whether the witness set is independent of one's own, since a contact witnessed only by a witness you also control produces receipts that tell you nothing you did not already assert; whether control is single-signature; whether a delegation chain stands behind it; and whether the count and toad admit duplicity detection under KAWA at all. THE KAWA CHECK IS DIFFERENT IN KIND AND THE DIFFERENCE IS LOAD-BEARING (Daniel, 2026-08-25). 'At least three witnesses' is taste, and a reasonable person could set it differently; whether a given count and toad permit duplicity detection is arithmetic the protocol fixes, and every implementation would agree on the answer. So the check splits: the KAWA question is a policy-free read over key state and may live in the library beside KeyState without giving heti-the-library a witness posture -- @0wrjurj0 forbids heti CHOOSING a set or a threshold, not computing a function the protocol defines -- while count, independence and reachability are taste and live in the TUI's own configuration where a person states them, alongside the standing witness set @7trt3us8 already put there. THE RELATION IS NOT RECITED FROM MEMORY: keripy ships the computation as ample() and heti pins a keripy fork, so the code calls it rather than re-deriving it, and a protocol correction then arrives with a keripy bump instead of drifting silently -- a wrong inequality here would write a false digit onto people's aliases. It stays 4 rather than becoming something else, and section 6.5 says why: the KAWA violation is the derivable fact, and the flag records that nobody has accepted it. PER-ALIAS, NEVER PER-USE. Appendix D floats varying thresholds by transaction stakes; rejected, because a per-use judgment cannot live in an alias and the alias is what this work is about. Implemented in order of remediability -- count, toad, KAWA and unreachable witnesses first, since rotate --add discharges them and a policy nobody can discharge is noise -- with independence and single-signature named here so a later session extends rather than redesigns.
                    A witness that declares itself a laboratory is the second seam for the test flag = decision:
                      nid: 0uq4v4fg
                      why: >-
                        @9nk9w47r gave the 6 flag one seam -- @0xdmh6tv's temp-witness dies with the session, so an identifier minted against it is a test identifier by construction -- and that is a fact about how heti MADE an identifier rather than anything it learned. bakobo/witness now lets a witness DECLARE that it is laboratory infrastructure, and makes an AID inherit that from its witness set (witness@vqqh6zdk). HETI ADOPTS THAT AS THE SECOND SEAM FOR 6, whose meaning is COIA Appendix D flag 6's verbatim: an experimental, test or demonstration environment with no real-world consequence. WHY A WITNESS'S CLAIM ABOUT ITSELF IS WORTH BELIEVING AT ALL: there is a testnet tag and deliberately no production tag (witness@pmtzkn6j). A witness asserting it is production makes a self-serving claim nothing verifies and no better than absence; asserting it is a laboratory speaks against its own interest, which is the only class of self-assertion worth reading. So the answer is three-valued -- declared, silent, and never production-asserted -- and NO SCREEN MAY RENDER SILENCE AS ASSURANCE, which is section 6.3's 'absence is never a guarantee' arriving from a second direction. THE UNION IS MONOTONE: one witness declaring testnet is enough and no quorum of silent ones excuses it, because a witness set is only as production-ready as its least production-ready member. TWO SEAMS, AND THE SECOND IS WORTH MORE. mint writes the digit when any designated witness declares it, which leaves --test as the case a person knows and heti cannot ask. resolve and refresh write it on a CONTACT whose witness set declares it, and that is the case this feature exists for: it says that somebody ELSE's identifier is laboratory infrastructure, which no screen in heti could say before. HETI DISTINGUISHES SILENCE FROM NOT HAVING ASKED. A witness heti holds an endpoint for and no declaration from has said nothing; a witness in a contact's set that heti has never reached has not been asked; and the screen says which, because collapsing the two reads as 'nothing claimed' when one of them is really 'heti does not know'. Rejected carrying this as the 4 unfit flag: a laboratory witness is not a weak one, and 4 records a weakness somebody MAY ACCEPT (@4dyjv053) where 6 is cleared by nothing, so folding them would offer an acceptance of a fact that acceptance cannot change. Rejected letting a declaration influence anything heti DOES: @9z0gf872's quarantine is unchanged, and a tag reaches a label and never an input.
                      children:
                        The declaration rides the OOBI rails heti already resolves, and what heti has seen it never unsees = decision:
                          nid: 39j9vrt2
                          why: >-
                            THE CARRIER IS A SIGNED rpy MESSAGE ON THE RAILS HETI ALREADY RESOLVES, not an HTTP call to an operator surface. witness@vqqh6zdk measured that a non-transferable witness AID cannot carry a fact about itself in its inception event -- its prefix IS its public key and commits to nothing in the event, and nothing in the ecosystem fetches that KEL anyway -- and chose the channel /loc/scheme and /end/role already use. That landed in the pinned keripy as the /decl/tags and /decl/attribs reply routes, so HETI NEEDS NO NEW DOOR: _absorb_replies already builds a Revery and calls registerReplyRoutes, which now registers those routes, so a declaration is verified against the witness's own key and stored under BADA on the very fetch that taught heti the witness's endpoint. REJECTED THE CONTROL PLANE, which is where the feature shipped first and which looked like the obvious client surface. It is unauthenticated and witness's own SECURITY.md says it must be bound to loopback and never published to a network; its address is a port no OOBI names, so heti would have to be told it or guess it, and guessing a port convention is the inference this repo refuses everywhere else; and nothing binds its answer to the witness's key. Reading the signed reply fixes all three at once and costs a pin rather than a subsystem. ONE KERIPY COMMIT WAS OWED AND HETI WROTE IT. Measured 2026-09-16 against a real witness serving a real OOBI: /oobi/<controller>/witness delivered a DeclRecord and /oobi/<witness>/controller delivered nothing, because replyEndRole emitted declarations only under the witness role, walking the witnesses of the controller being resolved. A controller knows a witness by that witness's own OOBI and by nothing else, so the one party deciding whether to DESIGNATE a laboratory witness was the one party who could not see that it was one. An OOBI on an identifier now carries that identifier's own declarations, on the declarer/relay split loc scheme already uses -- the declarer re-signs, anybody else replays the stored reply, so a declaration crossing a third party keeps its original signature. The pin is bakobo/keripy feat/decls-on-keyalg: the two upstream-bound commits cherry-picked onto heti's line, plus that third. Cherry-picked rather than merged because the branch they landed on carries 125 commits of upstream churn through coring, counting and structing, and heti's golden fixtures pin bytes that churn could move. WHAT HETI HAS SEEN IT NEVER UNSEES. witness@dhh2gnvv leaves monotonicity to the consumer and keeps the derivation pure, and it has to be enforced here because BADA is last-writer-wins by timestamp: a witness that re-declares with an empty tag list overwrites db.decls, and heti re-resolves its standing witnesses at every mint. So heti keeps a record of its own, union-only, per witness AID, and a tag once seen is never taken out of it -- otherwise a laboratory witness launders every identifier minted against it afterwards by re-declaring. Accepted, from @dhh2gnvv: two lockboxes can legitimately disagree about the same witness, which is COIA's creator-indexed class, and a lockbox with no history sees only today's claim. IT LIVES IN A FILE AT THE TOP OF THE HOME beside the lockbox's config copy, not in keripy's contact store where ACCEPTED_FIELD and the alias parts live. Rejected the contact store on a measurement: learn_witness deliberately writes no contact entry, so a field keyed by a witness AID would make every declaring witness appear in `contacts` as a nameless entry -- a visible change to an unrelated screen, smuggled in by a storage choice. The file travels in the archive because a backup is the whole home, which is exactly right: the memory is this consumer's, and restoring a lockbox restores what it had seen. A MEMORY HETI CANNOT READ IS A REFUSAL AND NEVER AN EMPTY ONE, because silently forgetting is precisely the laundering the file exists to prevent. Accepted cost: a corrupted file stops a mint until somebody deletes it, and the refusal names the file so they can.
                The library stores the parts; the TUI stays the only renderer = decision:
                  nid: 8eunte04
                  why: >-
                    The parts have to live somewhere, and the candidates were keripy's contact store beside ALIAS_FIELD and CONFIRMED_FIELD, or a TUI-owned file in the lockbox home the way @7trt3us8's config copy sits there. THE LIBRARY LEARNS, STORES AND MANAGES THEM, in the contact store. Rejected the TUI-owned file: two stores that must agree is how an alias saying CEO ends up beside parts saying CFO, and the library can already mutate the alias through rename, so the drift would be silent and heti-caused. @9z0gf872's quarantine survives untouched, because it forbids heti.anchored IMPORTING heti.coia and forbids an alias INFLUENCING EVIDENCE, and storing who this is, in what role, in what context breaks neither -- that is a general fact about an address-book entry, of which COIA is one rendering. an embedder gets the parts for free and the archive carries them, since it carries the whole home. THE TUI REMAINS THE ONLY RENDERER, because rendering needs heti.coia and the quarantine forbids the library importing it. ONE MUTATOR TAKES THE PARTS AND THE RENDERED STRING TOGETHER, so neither can be updated without the other: the library stores a rendering it cannot itself derive or check, and what closes the gap is that the drift window is the width of a single call, with a round-trip test on the TUI side covering what remains. Rejected amending @9z0gf872 to let the library render, which trades an AST-enforced boundary Daniel adjudicated for a convenience. Rejected storing no alias string at all and rendering on every read, which removes the drift by removing the duplicate but leaves Facet.alias unable to answer without COIA -- the same amendment wearing a hat. CONSEQUENCE: rename becomes an edit over parts for an entry that has them, and survives in its free-string form only for partless ones. The 4 acceptance record lives in the same store for the same reason.
                ? heti volunteers about flags at three levels, and the contextual one changes what a screen says and never what heti does = decision
                : nid: 77q4tzd9
                  why: >-
                    Daniel's commission on 2026-08-24 was that heti guide people to NOTICE flags and SUGGEST the maintenance that would clear them, without imposing much work -- so how much heti volunteers is the point of the exercise rather than a detail of it. THREE LEVELS, AND THEY STACK (Daniel, 2026-08-25). ON DEMAND: a flags command explains every digit on one alias in the user register, says what set it and what would clear it, and names the verb -- confirm for 0, an acceptance for 4, nothing at all for 6, 8 and 9 -- while a bare flags is the maintenance view, every alias carrying something, grouped by whose move it is, in the shape @3k0l2kdk's pending queue established. ON ENTRY: a count on the way into a lockbox, on the same terms as the pending count, one line and silent when there is nothing. AT THE ACT: granting a credential to a contact carrying 0, or issuing from an identifier one's own policy calls unfit, says so at the moment it happens. THE THIRD IS BOUNDED BY A HARD RULE -- IT MAY CHANGE WHAT A SCREEN SAYS AND NEVER WHAT HETI DOES -- and that rule is what keeps it inside @9z0gf872's quarantine, where a flag can warn a reader and can never become an input to a decision. It is the closest this design comes to that line, which is why it is written here rather than left to a screen's judgment. Rejected silence until asked, which makes the flags command the only surface and so serves only the person who already knows to look -- the kli failure @3k0l2kdk was written against, in a new place. Rejected blocking an act on a flag, which would make a display-only label into an authority and is the antipattern COIA names by name. TRADEOFF: heti gains a second thing it says unprompted on the way into a lockbox, and two such lines is the beginning of a wall of notices; the bound is that each is one line and each is silent when it has nothing.
            find adopts COIA's matcher and order; selection reaches it only after an exact alias and an identifier prefix = decision:
              nid: 6554erkg
              why: >-
                COIA v2 section 7 makes matching normative for the first time -- every term of the normalized query is a substring of the normalized, flag-stripped alias, ordered by four keys that leave no ties -- where v1 had one sentence that implied equality. FIND ADOPTS IT OUTRIGHT, predicate and order, because find is a search and section 7 is what a search is specified to do. SELECTION IS THREE TIERS: exact alias after normalization, then identifier prefix, then section 7's matcher as a fallback. This is a correction of the plan Daniel overrode on 2026-08-25. The plan argued that selection -- use, and the lookup behind whois, status, kel, rename, confirm, refresh, abandon and rotate -- must stay strictly exact, because a fuzzy match that resolves to exactly one entry is occasionally unambiguous and wrong, and use picks the capacity an act is performed in. Daniel ruled for helpfulness, and the override is sound for a reason the plan had not weighed: use already echoes the acting identifier on every invocation (@28psqnuh), so a fuzzy resolution is on the screen the instant it happens, and the capacity in play is never merely remembered. Several matches list rather than guess, exactly as today. The prefix tier stays ahead of the matcher because an identifier prefix is precise where a term substring is not.
            COIA 2.0 leaves one template and twelve pronouns, and heti carries all of them = decision:
              nid: 9wcrks3j
              why: >-
                COIA 2.0 was published 2026-08-26, seventeen hours after @9z0gf872's port went in against a draft, and it deletes the per-language template. Appendix A.0 fixes ONE template for every language -- {who} {role} {scope}, joined by single spaces, the scope field dropped when it is empty -- and says in terms that a generator emitting a connector does not conform. Appendix A.1 leaves exactly one per-language datum, the reflexive pronoun, and is NORMATIVE for the Generator class where 1.x's appendix was merely recommended. Measured before anything was changed: heti passed 110 of the specification's 136 golden vectors, and all 26 failures were generation -- 14 connectors heti still emitted, 12 languages it did not carry. HETI SHIPS ALL TWELVE LANGUAGES. The position it replaces -- that a localization no test exercises is a claim rather than a feature -- was right while a localization was three templates with allomorphy inside them, and stops being right when it is one word: a language now costs a table row, and refusing eleven of them buys nothing while leaving heti a non-conforming generator by A.1's own terms. THE Localization TYPE IS GONE rather than kept with a single field, because a dataclass named for a category the specification deleted models the domain wrongly and is an invitation to put a connector back into it; PRONOUNS and pronoun_for replace it, and the refusal of an unregistered language stays, because SS4.2 requires it and the reflexive case needs the answer. SS4.3'S THIRD PRECONDITION IS NOW ENTAILED RATHER THAN CHECKED. Normalization decides a character on what precedes it and never on what follows -- a combining mark survives after a letter, a joiner after a virama -- so a field cannot lose characters by being placed in a longer string, and a complete alias cannot come out empty once who and role do not. Under 1.x a language could register a CALLABLE template free to drop both fields, which is the branch that check existed for and the branch A.0 deleted. Recorded here rather than left as a comment because it is an argument rather than an observation, and it carries an oracle: every normalization vector in the golden file is offered as a role, and the entailment must hold on all 69. THE DEMO IS WHERE THIS WAS WORST, and it was half-fixed independently while this was being written. It minted 9-alice-as-secretary and said in prose that the alias carried COIA's 9 flag; 2.0 reads that string as a body with no flags at all, so the narration was false, and 9 in 2.0 means compromised. @5st68zfc's own commit ed69bb7 made it mint parted with --test an hour before this landed, which is what put the digit where the convention puts it; what this node changes there is only the body, me-as-secretary,6 to me-secretary,6. TRADEOFF ACCEPTED, NOT SOLVED: an alias heti composed before this reads cecilia-as-ceo-at-acme and one it composes after reads cecilia-ceo-acme, and @8eunte04's renderer recomposes a parted entry from its parts whenever its flags change, so a lockbox that straddles the change converges lazily and unannounced. No migration is built, because the renderer landed 2026-08-25 and heti is unreleased, so no lockbox holds a 1.x-bodied parted alias; SS10 permits it in any case, since a matcher compares against the stored alias as it stands and must not assume the current version produced it. The 1.x bodies kept in the golden file's parse and match sections are what prove heti still reads one.
        Facet.events is a read model over the KEL bytes, never an authority = decision:
          nid: 0pcyzzc8
          why: >-
            A history screen needs events, and parsing CESR at the screen would smear protocol knowledge into rendering. KelEvent carries sequence number, ilk, SAID, key count, threshold and seal count, each read straight off the serder with no replay. Witness count is deliberately omitted: rotation events carry deltas rather than the resulting set, so a per-event count would require replay — interpretation a read model must not perform — and the replayed fact already lives on KeyState. It serves own and other facets from the same clonePreIter bytes kel() returns, so nothing new is trusted that kel() did not already expose.
        The demo is a portrait of the user, and its transcript is scrubbed, not blessed = decision:
          nid: 5st68zfc
          why: >-
            Daniel commissioned a demo on 2026-08-18 and adjudicated its nature: A PORTRAIT OF THE USER, NOT OF THE PRODUCT. Every act in the demo is a line a person could type, driven through run_line with the console's own prompts answered by script. No library call the TUI does not expose, so a capability with no screen does not appear in it — which is what makes the demo evidence that the TUI works, rather than a second implementation of the end-to-end test. Rejected a bash script over a heti CLI, the shape first considered: heti has no non-interactive CLI (app.run refuses every argument but --help), and building one to serve a demo would invert the design by adding a second command surface whose only consumer is the demo. Rejected piping a script into the REPL, which the loop already accepts (repl._piped): getpass reads /dev/tty rather than stdin, so every passcode would stop the script dead, and the REPL holds one lockbox at a time where the story needs three parties visible at once. IT SERVES THREE USES AND IS ONE ARTIFACT — a thing to run once to see what a tranche built, a demo that distributes with the code, and the end-to-end oracle the TUI lacked. Shipping it is what makes the third true, since a demo nobody runs in CI is documentation that rots. THE TRANSCRIPT IS SCRUBBED, NOT BLESSED, AND IT IS NOT THE ONLY ORACLE. AIDs, SAIDs, timestamps, ports and paths differ every run, so comparison runs over a scrub mapping each to a stable placeholder — the same seam assert_plain_parity already uses for a screen that cannot render twice identically. The second half matters more: a golden file generated from the code's own output agrees with whatever the code did, including whatever it did wrong, so behavioural assertions ride alongside it — the issued credential verifies, the admit binds the presenter, the revocation flips the standing on a re-check, the spurn asserts nothing. Recorded because a golden transcript is tests-written-to-fit by construction and would otherwise look like the strongest evidence in the repo. THE WITNESS POOL MOVES ONLY AS FAR AS IT MUST. The demo needs real witnesses, because parties learn each other by resolving an OOBI and a witness is what serves one. Standing a witness up moves to heti/demo/witnesses.py so the shipped demo can reach it; the fault-injecting relay — drop, slow, refuse, garbage, canned — stays in tests/produce/witnesses.py and imports it. Two reasons rather than one: the fault modes are test machinery no demo needs, and code under src/heti is measured by the 100% branch gate, which a relay exercised only by unhappy-path tests would strain for no gain. THIS DOES NOT DISCHARGE TICK 2rpm, since publishing the harness in heti.testing waits on the external consumer @r5w4np names and an internal one is not that. Demo identifiers say that they are demo identifiers, because one that did not would teach the wrong lesson on a surface whose whole job is recognition. THIS NODE SAID THE DIGIT WAS 9 AND IT IS 6; the original claim is left standing beside the correction rather than quietly amended, because the mistake is the exact one COIA 2.0's CHANGES file singles out -- 1.x's 9 meant test environment, 2.0 reassigns 9 to compromised and moves test to 6, and it is the only renumbering that inverts a meaning. What the demo actually carried until 2026-08-26 was a 1.x-shaped label, 9-alice-as-secretary, off which heti read no flag at all, so the narration was false as well as out of date (@9wcrks3j). Tradeoff: heti demo relaxes an argv posture that had refused everything but --help, and every embedder now carries the demo module in its wheel. The dependency line is untouched — the demo needs only keripy, already a base dependency, plus the tui extra it fails closed without, exactly as heti itself does.
          children:
            'The demo is one script with two modes: an oracle run and a performance = decision':
              nid: 9ycr83cd
              why: >-
                @5st68zfc rules that the demo serves three uses and is one artifact -- a thing to run once to see what a tranche built, a demo that ships with the code, and the end-to-end oracle the TUI lacked. Driving it for the first time on 2026-08-21 showed the three pulling apart, and the one that loses is the first: run.py accumulates every line into a StringIO and app.py prints the whole transcript after the run has ended, so a person cannot watch the thing the demo exists to show them, and _console pins color=False, so no pill takes colour even at a terminal. TWO MODES OVER ONE SCRIPT. The story is written once; the mode is how it is delivered, never what happens. ORACLE MODE IS EXACTLY TODAY'S BEHAVIOUR and stays the default in CI -- buffered, uncoloured, unpausable, compared against docs/demo-transcript.txt. PERFORMANCE MODE streams each line to the live console as it happens, takes its colour decision from the outer console the way every other screen does (the rung is the console's, @79hc8zgy), and pauses at act boundaries. Rejected two artifacts, which is usually what 'modes' is a euphemism for: the story is the expensive part, and duplicating it is precisely how a demo and its oracle drift -- the failure @5st68zfc was written against. Rejected making performance the default, because the oracle is what makes this evidence rather than documentation, and a demo nobody runs in CI is the rot that node named. THE TRADEOFF IS NAMED RATHER THAN SOLVED: the interesting path is the one no oracle covers, since a paused, coloured, experimented-in run is compared against nothing, so a defect reachable only there ships. What bounds it is that the modes differ in delivery and not in acts -- every line still goes through run_line -- so a mode can change who saw what and when, and cannot change what happened. Measured 2026-08-22: a demo run is 8 seconds, so regenerating the golden costs 16, and the oracle stays cheap enough to run on every change rather than becoming a thing sessions avoid.
              children:
                The demo's witnesses can outlive the run, and the run can stop partway = decision:
                  nid: 8d6t375k
                  why: >-
                    app.py leaves the three lockboxes behind and invites a person to open one, while Witnesses.stop closes each witness Habery with clear=True over a temp=True keystore -- so the witnesses are gone and the designation in each identifier's KEL is permanent. Those lockboxes can be read and cannot be acted in, which makes the invitation false. A fresh witness does not repair it: a new witness is a new AID, and adding one takes a rotation that itself needs the dead witnesses to meet toad, so the loss lands at exit and nothing afterwards undoes it. THE POOL OUTLIVES THE RUN ON REQUEST. --keep-witnesses holds the witnesses serving after the last act, so what was left behind has something to talk to and the invitation becomes true. THE RUN CAN ALSO STOP PARTWAY, so an experiment can happen inside the story rather than only after it -- the case that matters, because the interesting state is mid-ceremony rather than at the end. Daniel priced the hazard on 2026-08-22 and accepted it: an experiment that damages state breaks the acts that follow, and the stakes in a demo whose identifiers carry COIA's 9 flag are low. ORACLE MODE MUST NEVER PAUSE AND NEVER KEEP, and that is a property rather than a default -- a run that can be interrupted and mutated is comparable to nothing, so the mode that produces the golden takes neither flag and the suite asserts it rather than trusting it. Rejected persisting the witness keystores (temp=False under --home), which would make the witnesses survive the PROCESS rather than the RUN -- a larger promise needing a way to start them again, which is what the throwaway-witness command is for and not what this is.
        heti can stand up a throwaway witness of its own = decision:
          nid: 0xdmh6tv
          why: >-
            A first experiment with heti needs a witness to point at, and there was nowhere to get one: @6rhk39t8's mint refuses a designated witness with no known endpoint, so an identifier worth anything needs a real witness before it can exist at all. demo/witnesses.py already stands up keripy's own witnesses in process -- real HTTP, real receipts, real escrow -- and hands out OOBIs, so the capability was present and unreachable except by running the entire demo. A REPL command reaches it. Rejected putting it in bakobo/witness, the sibling that exists for operating a real witness: right in principle and wrong for this case, because it makes the first ten minutes with heti a two-repo setup, and what is being asked for is not a witness to operate but one to throw away. THE COMMAND IS HONEST THAT THE WITNESSES DIE WITH THE SESSION. It is not a deployment and must not read as one; what it produces is an OOBI to resolve, and a warning that anything designating it is bound permanently to something that will not exist tomorrow. Tradeoff, and it is the one @5st68zfc already priced: code under src/heti is measured by the 100% branch gate, and a command that binds a socket carries unhappy paths only tests will ever reach. Accepted because the alternative is a capability that stays unreachable. THIS DOES NOT DISCHARGE TICK 2rpm -- the fault-injecting relay stays in tests/produce/, and publishing the harness in heti.testing still waits on the external consumer @r5w4np names.
          children:
            Throwaway witnesses are a supported, test-only library export = decision:
              nid: 5qnlx0wr
              why: >-
                @0xdmh6tv made throwaway witnesses reachable from the REPL and said publishing a harness in heti.testing waited on an external consumer. The 2026-10-09 newcomer trial is that consumer: a developer writing a first Python script against the anchored bundle cannot mint a witnessed identifier, because @6rhk39t8's mint refuses a witness with no known address and the only way to get one lived in heti.demo, which no document mentions. heti.testing therefore exports the same keripy in-process witnesses as a supported surface, named so its purpose is unmistakable (TemporaryWitnesses), started and stopped by the caller, handing out OOBIs. Its docstring and every document that shows it say what @0xdmh6tv's command says: these die with the process, and an identifier designating one is bound to something that will not exist tomorrow. Rejected leaving it in heti.demo, a package whose name says it is not meant to be used. Rejected a production witness in heti, which bakobo/witness exists for. This does not discharge tick 2rpm: the fault-injecting relay stays in tests. Tradeoff: heti.testing becomes public surface with the same 100% branch gate as everything else under src. Approved by Daniel Hardman 2026-10-09 (Q-AXSR) on a branch that never merged, and re-approved for this repo on 2026-12-11 (Q-RY73).
        A standing witness set lives in application configuration, and each lockbox takes a copy = decision:
          nid: 7trt3us8
          why: >-
            @0wrjurj0 rules that the caller states the witness set and the threshold per AID and heti does not choose, because a security-relevant knob that degrades quietly has to be a decision on the record -- and in the same breath it says what this node is: 'Applications may and should default; heti is not the layer that knows a deployment's witnesses.' The TUI is that application. Today every mint names its witnesses and its toad on the command line, which is the notary re-selected for every house; a person picks the notaries they trust once and refers to them afterwards. AN EXTERNALIZED CONFIG FOR THE APPLICATION (under ~/.config/heti) CARRIES THE DEFAULT SET, AND create COPIES IT INTO THE LOCKBOX. There is therefore no runtime precedence and no second source of truth: after creation the lockbox's own copy is the only thing consulted, and the application config is a template for new lockboxes rather than a fallback for existing ones. mint and rotate default from it; --witness and --toad override per command, so nothing becomes unstateable. THE SET CARRIES ITS TOAD, because a set without a threshold is not usable as a default, and @0wrjurj0's objection was to HETI picking a threshold rather than to a person picking one once and recording it -- the knob stays on the record, in a file the person wrote. THE BACKUP CARRIES THE COPY. A lockbox rather than a machine is the higher-priority config surface (Daniel, 2026-08-22), so @0sp4ygs0's archive carries the config and a restored lockbox mints under the set it was created with; leaving it out would make a restore silently adopt whatever the machine's application config says that day, which is the retroactive change this node rejects everywhere else. Rejected a reference rather than a copy, which would let an edit to the application config silently change what an existing lockbox mints under, retroactively and invisibly. Rejected lockbox-only configuration, which is right about storage and wrong about the person. Decided and cheap to reverse: witnesses are listed by OOBI URL rather than bare AID, with resolution lazy at mint so create stays offline; TOML, read through stdlib tomllib and copied as bytes, so there is no write path and no new dependency. THE LIBRARY NEVER LEARNS ABOUT IT -- this lives in the session/TUI layer and heti.anchored.produce keeps @0wrjurj0's posture exactly as written. Tradeoff: a person who edits the application config and expects existing lockboxes to follow will be surprised, so the screen that takes the copy has to say that it took one. CORRECTED 2026-08-23, before the code was written: mint defaults from the standing set and ROTATE DOES NOT. Rotate already gives silence a meaning -- omitting --witness carries the identifier's current set forward, and the screen says so in those words -- so defaulting the standing set into it would move an existing identifier's witnesses with nothing on the line saying so. An identifier minted --no-witnesses would acquire them, and one minted with an explicit set would be moved onto the standing one. That is the quiet degradation @0wrjurj0 forbids and the retroactive change this node rejects everywhere else, arriving through the node that cites them, so the original clause naming rotate was wrong rather than merely unbuilt. Adopting the standing set at a rotation stays possible as an EXPLICIT verb and is not built, having no consumer. Hand-edited rather than minted, because i is add-only; approved by Daniel Hardman 2026-08-24.
          children:
            The library reads the application configuration only when a caller asks it to = decision:
              nid: 5lz940sh
              why: >-
                @7trt3us8 put the standing witness set in application configuration under ~/.config/heti and ruled that the library never learns about it. That posture was right for heti.anchored.produce and left a library user with no way to share the TUI's defaults short of parsing the file themselves. heti.config.load() reads the same file, through the same stdlib tomllib, and returns the standing set: witness OOBIs and a toad. It is called only by a caller who wants it. Nothing in heti.anchored.produce imports or calls it, so @0wrjurj0's posture holds exactly: a lockbox still mints under what its caller states, and a library never reads a file in the user's home behind its caller's back. Rejected having Lockbox.create or mint read the file when no witnesses are given, which turns silence into a security-relevant default @0wrjurj0 forbids. Rejected leaving the parser private to the TUI, which forces every embedding application to re-derive the format. Tradeoff: one more public name, and the configuration file's format becomes a published contract. Approved by Daniel Hardman 2026-10-09 (Q-AXSR) on a branch that never merged, and re-approved for this repo on 2026-12-11 (Q-RY73).
    Everything crossing into heti crosses through a door that bounds it = decision:
      nid: 43yrwwmz
      why: >-
        heti validates what bytes MEAN with real rigour -- an OOBI's replies are verified against the inception event and unverified content is dropped (@6rhk39t8), a schema's SAID must reproduce from its own bytes, a seal's shape is checked against the four KERI defines, the settings file refuses a key it does not read -- and until now it never asked HOW MANY bytes there are. lockbox._fetch did `answer.content` on an httpx GET to a URL a stranger chose, with a timeout and no size limit, so a hostile endpoint could return gigabytes into memory before anything looked at them; commands._read_bytes did source.read() on a whole file, and every ceremony artifact -- grant, proposal, signature -- arrives through it. Both are one typed line away. EVERYTHING THAT CROSSES INTO HETI CROSSES THROUGH A DOOR THAT BOUNDS IT. THE BOUND IS A FLOOD GUARD AND NOT A PROTOCOL OPINION, which is what fixes its size: it is set well above any real payload, because its job is to stop unbounded allocation rather than to second-guess what a KEL may weigh. The largest legitimate answer heti fetches is a witness's replay of an identifier's whole key history with its receipts, and an identifier with ten thousand events would still be an order of magnitude inside the bound. A STREAMING READ THAT STOPS AT THE BOUND, never a length check. Rejected trusting Content-Length: it is chosen by the same party as the body, it may lie, and a chunked response does not carry one at all -- so a check against it protects nothing while looking like it does. Reading in chunks and stopping means heti never holds more than the bound whatever the server sends, which is the property worth having. THE REFUSAL IS PERMANENT rather than retryable. A server that sent too much will send too much again, and a file that big will not shrink; saying 'try again' would be false comfort, and the retryability line is part of the error standard rather than decoration. TRADEOFF ACCEPTED: an implausibly long key history would be refused rather than absorbed. heti would rather refuse an identifier it cannot hold than exhaust the memory of the process that was asked to look at it, and the refusal names the bound so the person can see what happened. Rejected leaving it alone, which is where this started: the failure mode is that any address a person pastes can exhaust memory before a single check has run, and no amount of careful semantic validation downstream helps, because none of it has happened yet.
      children:
        Issuance content is bounded at the issue door, because that door is a boundary in practice = decision:
          nid: 48xdg2s2
          why: >-
            Tick 6hq6. Every verb that builds a credential from caller content (Registry.issue, OwnFacet.issue, issue_direct, issue_signed, propose_issuance) materialized attributes, aggregate, edge and rules with dict()/list() and walked them through _minted, Aggor, Compactor and the schema validator with no count on items, depth or size. THE SCOPE QUESTION FIRST: these verbs are called by a key-holding local caller, not across a network, so by topology they are not a trust boundary. Decided they ARE one, on what crosses them rather than on who calls: attributes are the part of a credential that is about somebody else, and they routinely originate in untrusted application input — a web form, an imbu request, a pasted wizard answer — that the caller hands through without measuring, because the caller reasonably assumes the library that builds the credential is the layer that knows what a credential can hold. Rejected exempting the verbs as internal: an unexamined 'it is internal' is exactly how input-handling.md gets quietly exempted, and the cost of the bound is one cheap walk. Rejected bounding only the aggregate, which Copilot raised on PR #9: the attribute door has had the same shape since the verb existed, and a bound on one of an alternate pair implies the other is checked. ONE DOOR, ONE BUDGET PER CALL. _bounded_issuance measures every content input of one issuance together — attributes or aggregate, edge, rules, and the issuee, schema and nonce strings — because they all land in one ACDC, so per-section budgets would let a caller put the whole budget in each. It runs FIRST, before any materialization, any rules resolution and any schema lookup, and it is total: it reads len() before iterating a container, so an enormous range() or list is refused without being walked; a self-containing structure stops at the depth bound rather than looping; a str is counted by code points before it is encoded, so encoding never exceeds the remaining budget. THREE NUMBERS, all flood guards rather than opinions about what a credential weighs. 256 KiB of content, which is verifying.ACDC_BYTES_LIMIT: there is no point in heti building a credential larger than heti's own verifier will read, and a real credential is a few KB. 32 levels of nesting, four times the schema walker's DEPTH of 8 and far past any real edge group or attribute block. 8192 items, counting every mapping entry and sequence element, which bounds per-item work (one nonce and one SAID per block) that a small byte budget alone would not, since an empty block costs a byte and a Noncer. One coded refusal, e.input.range.issuance.f, permanent, naming the section, the measure and the bound and never echoing the content; a caller has no use for telling the three measures apart by prefix, since the remedy for each is the same. KEPT COMPLETE BY A TEST: tests/test_input_doors.py gains a census that finds every public library function taking attributes, aggregate, edge or rules and requires it either to call the door before anything else touches those values or to delegate, by name, to a function that does. The census matches on parameter names, so a public function that shares one without building an ACDC (an exn's body, a chain verifier's edge) is listed in ISSUANCE_EXEMPT with its reason, and an exemption that no longer names a function fails, so the list cannot outlive what it excuses. It keys every function by qualified name, Class.method for a method, so a published module function and a method sharing its name (grouping.propose_issuance and Membership.propose_issuance) are two verbs judged separately, rather than one ambiguous name the census can only flag; renaming the published function to satisfy it was tried and broke the produce surface. THE BUILT CREDENTIAL IS HELD TO THE SAME BOUND. The door's count is an estimate and cannot be exact: JSON writes a control character as a six-byte escape, so fifty thousand NULs passed the door and built a 300 KB credential heti's own reader refused (codex's hostile pass on #53). Every issuance therefore checks its serialization against ISSUANCE_BYTES_LIMIT where it validates what it built, before anything anchors, and a joining member checks a peer's proposal the same way. Rejected making the door count JSON-escaped length, which would duplicate the serializer's rules and still miss the envelope. The door also refuses by name a container too long for Python to measure and an integer past Python's limit on writing one out, and a group proposal's stamp is measured with its content. NOT DEFENDED: a caller-supplied Mapping or Sequence whose own __len__ lies. That is code in the caller's process, not data, and nothing a door can do bounds hostile code. Tradeoff: a legitimate credential above 256 KiB of content or 8192 items is refused at issue; heti would refuse to verify the former anyway, and the latter is far past anything the schema corpus describes.
    A facet states its signing algorithm at mint, and keeps it for life = decision:
      id: xln7d5dw
      why: >-
        heti minted Ed25519 facets and offered no way to ask for anything else, because keripy's
        default is Ed25519 and nothing had needed otherwise. The EU digital identity ecosystem
        needs otherwise: ARF v3.0.0 OIA_03 says Wallet Units, PID Providers, Attestation Providers
        and Relying Parties "SHALL only use cryptographic algorithms included in the ECCG Agreed
        Cryptographic Mechanisms v2.0", and ECCG ACM v2.0 does not agree EdDSA at all -- it lists
        EC-DSA and its relatives and omits Ed25519 and Ed448 entirely. So a facet whose signature
        an EU verifier will ever touch cannot be Ed25519, whatever ETSI TS 119 312 v2.1.1 now
        recommends on its own account (it rates EdDSA R, and its Table 2 NOTE 1 says in terms that
        this is ETSI's recommendation independent of the ECCG list). That is not heti's fight to
        pick, and it is not a fight heti can win by having an opinion; it is a constraint arriving
        from outside, so the answer is a knob rather than a new default. THE ALGORITHM IS STATED AT
        MINT AND NEVER AFTERWARDS. Like establishment_only (@6rhk39t8's neighbour), it is written
        into the identifier at inception and cannot be rotated away from, so it is stated once or
        not at all; unlike the witness set, silence here means Ed25519 rather than meaning nothing,
        because a default that refused to exist would break every existing caller for the benefit
        of a case most deployments do not have. Rejected inferring it from a use ("this facet is
        for EU work"), which would put heti in the business of knowing what a caller's verifier
        accepts -- the same posture @0wrjurj0 refuses for witnesses, and for the same reason: a
        security-relevant choice that heti makes quietly is worse than one a caller has to write
        down. THE CURVE HAD TO BE MADE TO SURVIVE ROTATION BEFORE THE KNOB WAS WORTH HAVING.
        Probing the pinned fork on 2026-08-27 showed keripy accepting icode at inception and then
        moving the identifier to Ed25519 at its first rotation, silently: Hab.incept never
        forwarded ncode to the manager, so the pre-rotated commitment was always made with the
        default, and Hab.rotate had the same gap. Shipping the knob over that would have handed a
        caller a P-256 facet that worked until it didn't, at a moment nobody chose, breaking every
        verifier holding a certificate over the old key -- which is the quiet degradation this
        repo refuses everywhere. Fixed in the fork instead (bakobo/keripy
        feat/preserve-key-algorithm-on-rotation) and the pin moved, so heti's knob rests on a
        substrate that keeps its promise rather than on a caveat in a docstring. Tradeoff: the pin
        now names a branch commit rather than one on the fork's main, and it stays there until that
        work lands upstream or on main.
    POSIX-only, because the guarantees heti makes are POSIX guarantees = tension:
      nid: 43hnyugr
      opened-by: dh
      with: (heti lets any Bakobo process participate in a KERI/ACDC verifiable ecosystem@q4m7tk)
      nature: >
        heti imports fcntl unconditionally (@43f5l56f), so on Windows it does not import at all.
        That is a real narrowing of "any Bakobo process", and it is not a considered platform
        strategy — it is three POSIX-shaped choices nobody weighed as a set. The home lock is a
        kernel-released flock (@43f5l56f). A restore reproduces a file's permission bits with
        os.chmod, so a keystore that was readable by its owner alone comes back that way
        (@0sp4ygs0). And the consume half's scratch environment expects a RAM-backed directory,
        which is what makes verification cost about what the replay costs and touch no disk
        (@wklziv). Each is right for the reason it was made. Together they decided something
        larger than any of them did, and nobody was asked.
        THE DISCOMFORT IS THE POINT, so this is opened rather than settled. Two things are wrong
        at once and only one of them is the platform. A person on Windows is not told heti is not
        for them; heti fails to import, which is the illegibility the error standard refuses
        everywhere else — every other obstacle in this repo arrives as a sentence naming the
        obstacle and the remedy, and this one arrives as an ImportError. And of the three, two
        would fail SOFTLY rather than loudly if the import ever succeeded: os.chmod honours only
        the read-only bit on Windows, so a restored keystore would be readable by everyone on the
        machine while archive.py's own docstring says the loosening is what it exists to undo;
        and a scratch environment on a non-tmpfs temp directory writes to disk while this tree
        says no disk is touched. A silent loosening is worse than a refusal, and a repo that
        fails closed everywhere else should not fail open on the platform question alone.
        WHAT WOULD DISCHARGE IT is neither porting nor declaring. Porting is not obviously worth
        it, and declaring POSIX-only in the README is what makes an accumulation look like a
        decision without ever becoming one. The honest middle is that each gap is named and
        priced, so a later reader can see what was chosen rather than inherit what accreted —
        which is what the three ticks are for.
      status: open
      revisit-when: >-
        somebody asks to run heti on Windows, or the flock becomes the last POSIX dependency
        standing. Ticks ~2aqj (the flock has no Windows equivalent) and ~74fj (the scratch
        environment's RAM-backed premise fails) are two of the three concrete gaps. The third,
        os.chmod being near-inert there, is closed by @6u09gqsv, which makes a restore refuse
        rather than break its promise; closing the other two would turn this into a decision
        rather than an accumulation.
    A transferable facet signs the KERI HTTP dialect over the request it sends = decision:
      nid: 7cfnvqme
      why: >-
        imbu's IAR gate requires the HTTP signer to be a transferable AID that can seal the
        challenge nonce in its own KEL, but heti's public request signer only holds an ephemeral
        non-transferable key. Give OwnFacet.sign_request(method, url, headers, body) the
        same keripy ending.siginput dialect that anchored consume verifies, with the facet's
        current key and KEL as the verification evidence. Return the complete headers to send,
        including a computed RFC 9530 sha-256 content-digest whenever body bytes are present,
        and cover that header in Signature-Input; otherwise a valid signature could accompany a
        substituted POST body. Sign @method, @path and Signify-Timestamp as imbu requires. The
        current dialect does not cover query or authority, so the URL contributes its path only.
        Refuse a non-empty query or fragment before signing: silently dropping one invites the
        caller to believe that a changed query would invalidate the signature. The authority
        remains unsigned and the receiving service must select its own endpoint policy. Refuse
        an abandoned facet because the public request signer should not authenticate a facet
        whose key history has deliberately ended, even though the old key can still make a raw
        signature. Derive the HTTP alg parameter from the current public key code: Ed25519 and
        P-256 use different algorithms, and an unknown key code must refuse rather than claim
        Ed25519. Refuse a jointly controlled AID until a real group-signing ceremony exists,
        even if someone constructs
        an OwnFacet handle for it. Rejected teaching each harness or consumer keripy internals:
        the signer and verifier would silently drift on the RFC 9421 signature base.
    A transferable facet signs an RFC 9421 response through fiki = decision:
      nid: 43y5stmw
      why: >-
        imbu signs every answer to an authenticated control-plane request with its principal's
        facet (imbu this.i @50sps0h3, imbu tick 2gb7), and heti's public signer returns only an
        indexed CESR signature, which fiki's sign_response cannot use. Give
        OwnFacet.sign_response(status, request, headers, body, covered) and return the headers
        fiki.sign_response produces, signed with the facet's current key and keyid set to the
        facet's AID. The response form is plain RFC 9421 section 2.4 as fiki writes it, not the
        KERI dialect @7cfnvqme signs requests in, because keripy's ending has no response form and
        no consumer in the estate verifies a KERI-dialect response; fiki already implements the
        req-bound binding of an answer to the request it answers. A verifier resolves the AID to
        its current key through fiki's resolver hook, since a transferable prefix embeds only its
        inception key. BY DEFAULT IT ALSO BINDS THE REQUEST'S OWN SIGNATURE when the request carried
        one, which fiki's default leaves out: without it an answer verifies against an identical
        request from any other signer, so a response could be replayed across requester identities
        (codex hostile pass on heti#48). A caller that names its own covered set gets exactly that
        set. Keep @7cfnvqme's refusals, for its reasons: a jointly controlled AID, an
        abandoned facet and an unapproved one. Ed25519 only, because fiki signs and verifies
        nothing else; a P-256 facet refuses by name rather than producing a signature no fiki
        verifier accepts. Rejected having imbu decode the indexed CESR signature: that puts
        heti's serialization knowledge in its consumer (@dmumkb in imbu), which is the drift
        @7cfnvqme was written to avoid. Additive: nothing existing changes.
    A facet signs an unanchored JSON ACDC that heti itself can verify = decision:
      nid: 83gk46h3
      why: >-
        The proofing agent's IAR is signed but has no KEL seal or registry, so neither direct nor
        registry issue produces what Lockbox.verify_signed_acdc already judges. Add
        OwnFacet.issue_signed(schema, issuee, attributes, nonce) as a JSON-only builder returning
        the complete CESR transferable-signature stream, using the existing schema-directed
        attribute and nested-SAID builder plus format-aware fitness check before signing. Require
        an expanded issuee, canonical top-level challenge nonce and timezone-aware
        proofingDatetime because the verifier already requires those fields; otherwise the
        producer would emit bytes its own verifier refuses. The signature names the issuer's
        current establishment couple, and the act adds no TEL update, KEL seal or retained
        credential. JSON-only follows the current public issue path; CBOR and MGPK remain valid
        verifier inputs but expanding this producer to them requires kind-specific SAID filling.
        Refuse jointly controlled AIDs, whose one-member signature cannot satisfy a group.
        Also refuse an abandoned facet, matching direct issuance: a proofing agent should not
        mint a new IAR after ending its key history even if the old signing key still works.
        Bound the complete CESR stream to the verifier's signed-ACDC byte limit before returning
        it, since a larger artifact would be produced successfully but refused by heti itself.
    A signed unanchored IAR verifies against its named establishment state = decision:
      nid: 9ku87k5y
      why: >-
        Sam’s proofing agent signs the IAR body without sealing it in a KEL. A separate Lockbox verb therefore verifies the ACDC schema and a CESR transferable signature group against the issuer’s exact verified establishment event, under the caller’s KEL recency bound, and returns a signature-proof verdict distinct from the registry/anchor verdict. The authenticated issuer, expanded issuee, top-level challenge u and timezone-aware proofingDatetime come only from that parsed and fitted body; malformed or absent fields refuse by name. A second check finds the challenge as an exact SealNonce in the citizen’s verified KEL. An absent establishment event or nonce seal is retryable, because the event may still be in flight; a mismatched signature or malformed claim is permanent. A historical establishment reference authenticates keys but does not establish when the IAR was signed; imbu must apply its own maximum-age policy to the authenticated proofingDatetime. Sam’s exact SAID vectors retain his invalid raw next-key field as an isolated oracle, while live KEL verification uses valid next-key digests and different SAIDs.
    Credential schema formats constrain issue and verification = decision:
      nid: 9mmqt8kh
      why: >-
        A schema that declares format: date-time promises a timezone-aware timestamp, but keripy calls jsonschema without a format checker, so an offsetless validFrom passed both issuance and verification. A credential that does not fit its declared schema must neither be sealed by an issuer nor reported as verified. Keep keripy schema checking for its normal shape and resolver behavior, then apply jsonschema format validation to the same parsed ACDC fields at every issuance door and at the verifier door, including far nodes and non-JSON encodings. Install jsonschema format support as a base dependency: without rfc3339-validator, date-time silently passes even when a format checker is supplied. Reject malformed formats through the existing named schema-mismatch and misfit errors before anchoring or gathering. A schema may use other standard format keywords, so the complete jsonschema format extra is preferable to installing only the date-time plugin.
      children:
        A schema is checked as JSON Schema 2020-12 or refused = decision:
          nid: 5ygc8ygm
          why: >-
            ACDC 1.0 says the schema dialect MUST be JSON Schema 2020-12, that the validator MUST control the dialect its tooling uses, and that when $schema is present it MUST be exactly https://json-schema.org/draft/2020-12/schema (kswg-acdc-specification spec/spec-body.md:226, commit f0bd097). heti broke that: jsonschema.validate picks its validator class from the schema's own $schema, so a draft-07 schema was checked under draft-07 rules and its credential reported valid (keri-conformance-suite ACDC-0016 expects not-valid). Daniel decided on 2026-10-15 (Q-HRKW) to fix heti directly. fit() is the one function every issuance door and the verifier door pass through, so the rule lives there: a $schema that is present and is not that exact string is refused before keripy or jsonschema sees the credential, and validation names Draft202012Validator explicitly, so an absent $schema means 2020-12 rather than whatever the library's default becomes. The comparison is exact string identity because the spec says to treat the value as an identifier; a trailing # or http scheme is a different identifier. The rule covers every $schema the validator would read, not only the top one: jsonschema re-reads $schema in each subschema it descends into, including a schema reached through $ref from the lockbox, so one nested or referenced draft-07 declaration would switch that branch back (codex's hostile pass on heti#59 reproduced it). Every $schema string anywhere in the schema is checked before validation, and every schema it references is retrieved and checked too, transitively, whether or not the credential at hand reaches it: ACDC lets a static schema be distributed in parts, and the parts make one schema, so a foreign part is the schema's defect and the verdict must not depend on which optional fields a credential carries (codex's second fix pass on heti#59). A reference that cannot be retrieved for any other reason is left to validation, as keripy leaves it. A non-string value under that key is a field named $schema inside properties and is left alone; a dialect string sitting in const, enum or default data is refused too, which is the closed side to fail on. The refusal carries its own code under e.input.format.schema., and every fit door lets it through unwrapped rather than folding it into SCHEMA_MISMATCH or MISFIT_ACDC, because 'this schema is unusable' and 'this credential does not fit its schema' call for different remedies and only the first is the schema publisher's to fix. Consequence accepted: every GLEIF vLEI schema published in WebOfTrust/vLEI schema/acdc declares draft-07, so heti refuses vLEI credentials until GLEIF republishes. Rejected refusing only at learn_schema: a lockbox may already hold such a schema, and fit is the door every use crosses. Rejected tolerating draft-07 for interop: the spec makes it a MUST, and a validator that lets the schema choose its rules has given the issuer control the spec reserves to the verifier.
    Verdicts expose disclosed claims and signature key age without deciding policy = decision:
      nid: 59m2mwe5
      why: >-
        imbu must compare the IAR’s proofed identity with requested State credentials, but its boundary forbids parsing ACDCs or importing keripy. The proof therefore has to leave heti as authenticated data. Both verdicts expose claims copied from the parsed, schema-fitted, SAID-verified ACDC: an expanded a section is a direct JSON claim map; an expanded aggregate A section is an A-keyed JSON map of disclosed blocks by their original decimal positions, excluding its AGID and every withheld digest-only block; a compact whole section yields an empty map. An immutable Mapping facade returns copies of plain JSON values, so a caller cannot alter the verdict by mutating a nested list or object it read. The signing verdict also reports the exact establishment sequence and SAID named by the verified signature and whether that couple equals the issuer’s last establishment event in the KEL observed under this call’s recency bound. A historical signature remains genuine; its acceptability is imbu policy, so heti reports false without refusal. CORRECTED AFTER REVIEW: keripy derives section and nested SAIDs for the credential identity without comparing them to the presented d labels, so heti checks each disclosed section, nested block and aggregate block SAID in the artifact’s own encoding before exposing any claim. Structural d labels and concealed nested blocks are omitted from claims; the values exposed are the disclosed application values, identical across honest JSON, CBOR and MGPK encodings. The additions have defaults and leave frozen verdict hashability intact. Current establishment means current as of observed[0].age: a retryable gather may reuse state within the caller’s recency window, so a recent rotation can remain unseen until observation refreshes. Rejected using the IAR’s self-asserted proofingDatetime to decide key currency: it does not prove signing time, especially after a key compromise.
    A verifier learns TEL state from an Observer it controls, never from the issuer at verification time = decision:
      nid: 0q284rh8
      why: >-
        A verifier must refuse a revoked credential even when the holder withholds the revocation,
        and it must do so without asking the issuer at the moment of verification: "a registry
        consulted at verification time is a phone-home in disguise" (keri-bible 05 §9). The spec's
        split is a Registrar under the Issuer and an Observer under the verifier, and Sam Smith
        presents it as the witness/watcher governance split replayed one layer up (The Digital
        Identity Tradespace). heti implements the verifier's half, the Observer and the verifier's
        use of it; bakobo/witness implements the Registrar (witness this.i @r3aonvlz). The Observer
        is neither a witness nor a watcher: it keeps registry state and depends on heti's own KEL
        gathering for key state. No spec defines the Registrar/Observer wire protocol and neither
        component exists upstream (keripy registraring.py is a stub), so the protocol here is ours.
        Daniel decided the design 2026-09-24 (Q-CW26, R-YSGN); brief 6 implements it for the SEDI
        Summit. Rejected a holder-supplied TEL alone, which a holder can withhold; rejected
        fetching from the issuer or its Registrar when verifying, which is the phone-home.
      children:
        The Observer is a local process the verifier runs, reached on loopback = decision:
          nid: 9q7v3enw
          why: >-
            The Observer must receive pushes at any time, including when no verification is
            running, and outlive any one verifier call, so it is a long-lived process with its own
            store rather than a verb inside a lockbox. heti ships it as a module run as its own
            process; a verifier reaches it only on loopback. Several verifiers on one host may share
            one Observer, as "one or more Validators" in the spec allows. Rejected running it inside
            the verifier's lockbox process, which would couple subscription liveness to whether a
            verifier happens to be open.
        The Observer subscribes once and judges every pushed chain itself = decision:
          nid: 4fgkgc3t
          why: >-
            The Observer is configured with one Registrar: its URL and its AID. It subscribes once,
            naming its callback, and thereafter only receives; it never polls, and nothing a
            verifier does makes it contact the Registrar. Each batch must be signed by the pinned
            Registrar AID and carry the next batch number; a new subscription begins with a batch
            holding every head, because an Observer that subscribes late, or after a gap, knows
            nothing a later batch would repeat. Every chain in a batch is verified with keripy's v2
            registry code against the issuer's KEL as heti gathers it under its own recency bound,
            never against KEL bytes the Registrar supplied: the Observer must not rely on the
            Registrar's word. A chain that does not verify, forks from the held head, or is older
            than it is refused, and the head held stays. A gap in batch numbers makes the Observer
            refuse until it has recovered. Recovery is unsubscribe then subscribe: the Registrar
            treats a repeated subscription as the same one and continues its sequence (witness
            this.i @o64bkgtl), so only a new subscription starts again at batch 1 with every head.
            Each subscription carries a fresh random nonce the Observer chooses, which the
            Registrar puts in every batch it signs for that subscription, and the Observer refuses
            a batch carrying any other nonce; otherwise a captured batch 1 from an earlier
            subscription, still inside its signature's age, could close a later gap with old heads.
            Freshness is per registry, not per batch. A registry whose pushed head is refused, or
            that a full batch omits, is gapped until a later batch delivers a verified head for
            it, so a batch whose revocation head failed verification does not certify the
            issuance it would have replaced. A resubscription gaps every registry until the new
            subscription's full batch 1 delivers a verified head for it; an empty full batch
            closes the subscription's gap and nothing else.
            The Observer learns each issuer's key history from OOBIs it is configured with, never
            from the Registrar. Every start counts as a gap, since batches sent while it was down
            are gone, and while a gap stays open it asks again at a configured interval longer
            than the Registrar's window; a Registrar it cannot reach leaves the gap open rather
            than failing the Observer.
            AVAILABILITY FOLLOW-UP (2026-09-25): a head refused for a retryable KEL, anchor or
            OOBI condition is retained for later local ticks, since the issuer may publish nothing
            again after the missing evidence arrives. One latest pending head per registry is
            retried with exponential backoff; work and retained bytes have hard caps, so an
            untrusted Registrar cannot turn failures into unbounded memory or per-tick work.
            A later head or resubscription supersedes the old pending one. Permanent refusals
            are never retried. The pending queue is in process only: a restart resubscribes for a
            full batch, while the durable store continues to hold only verified heads. A retry
            clears a registry's gap only after the chain is judged against independently gathered
            KEL and extends the held head; an unverified head never earns freshness.
            BATCH AVAILABILITY FOLLOW-UP (2026-09-25): judge all heads in one batch against one
            independently gathered KEL observation per issuer, including a failed observation;
            the Registrar's supplied KEL still carries no authority. Authenticate, size-check
            and shape-check a batch at the callback, then acknowledge and queue it promptly.
            One worker judges queued batches in number order, so an arrival while its predecessor
            is being judged cannot create a false gap. A bounded queue rejects overflow rather
            than accepting work it cannot retain. A genuinely missing number eventually opens
            a gap and starts a fresh subscription; the queued batch cannot close it. The store's
            nonce and next-number recheck remains the final authority when each judgment commits.
            Acknowledgment is not verification: reads remain gapped until the worker commits
            verified heads, and a restart resubscribes to recover any acknowledged in-memory work.
          children:
            The Observer declares the page size it reads, and applies a paged batch only when all its pages are in = decision:
              nid: 8n6c2cl4
              why: >-
                Measured 2026-11-03 for witness-kel-growth-2 (plan imbu-donation) on keri-bench's 40k fill: a full batch runs about 900 bytes a head and the Observer read at most MAX_BATCH, 16 MiB, so past about 18,600 registries every full batch was closed unread, and because a full batch is the Observer's only way back from a gap, the gap was permanent. bakobo/witness @9665wt3d lets a subscriber declare a page size and pages every batch larger than it under one number. DECISION: the Observer subscribes with pages = MAX_BATCH. A page arrives as a batch does, verified on its own signature against the Registrar's AID, and is held under the batch's number until all of its pages are in; only then is the batch assembled, its heads in page order, and judged and applied through the existing path as one batch. A batch with no page field is page 1 of 1, which is every batch an older Registrar sends. Pages of one number must agree on subscription, full and pages; a page that disagrees, repeats with different heads, or names a page outside 1..pages is malformed; a repeated identical page is acknowledged and ignored. Held pages count against MAX_QUEUED_BYTES like a queued batch, so the bound on what the Observer holds is unchanged and one snapshot now has to fit it rather than one body. A page is acknowledged when it is held, so the registries it names, or every registry for a full batch, read as pending from that moment rather than from the last page. A number whose pages stop arriving is a gap once the page grace passes with no further page, the grace restarting at each page so a slow delivery is not cut off. The page grace is the Observer's resync interval, which must already exceed the Registrar's window and so exceeds any delivery deadline the Registrar may be given (at most half its window), and 600 s for an Observer built without one; GAP_GRACE, 5 s, was shorter than the Registrar's default 10 s delivery deadline, so a page within its deadline could be abandoned (codex on imbu's land of this pin). A whole batch, or a page of another count, under a number whose pages are held contradicts them and is malformed, and the last page of a held batch needs no new batch slot. Deploy order: after the Registrar's @9665wt3d, because a Registrar that predates it refuses a subscription that declares pages (its subscription accepts exactly callback and nonce). Tradeoff: one snapshot is now bounded by the 64 MiB queue rather than a 16 MiB body, about 70,000 registries, past which the held pull design is next.
            ? A refused head is retried until it verifies or fails for good, and a gapped registry tells the verifier nothing about revocation = decision
            : nid: 3prxc795
              why: >-
                Revises @4fgkgc3t's AVAILABILITY FOLLOW-UP (heti-observer-gap, plan keri-adoption, 2026-11-01; keri-bench tick 52qg). MEASURED: in keri-bench's office-day-3homes rerun at heti 980ee85, 94 of 96 revocations reached verifiers in 307 to 1,228 s and two never did. imbu published both revocations, but the Observer kept each issued chain with gap=1 for the rest of the run, 3,263 and 5,034 s later. In the same stretch heti's KEL gathers were refusing with e.state.pending.observation.r, the issuer's key history about 870 s old and nothing fresher from its witnesses, which is the retryable condition that sends a head to the retry queue. That queue held at most 64 heads and 16 MB in memory, and a retryable head that did not fit was dropped without a word. Nothing else ever closes a registry's gap: a revoked registry publishes no later head, and the Registrar has no per-registry read to fetch it from (witness serves only /publication and /subscription). So one burst of stale KEL left registries gapped for good. A full batch with one stale issuer behind it refuses every one of that issuer's heads, and 64 queue slots can fill and stay full. The bench's evidence carries no Observer log, so which of those two filled the queue is inferred, not observed; the drop itself is reproduced by a test. THE RULE. No refused head may be forgotten while its registry stays gapped. A head refused for a retryable reason is kept in the Observer's SQLite store, one per registry, and judged again against freshly gathered KEL on a bounded schedule: exponential backoff from 1 s to a 60 s ceiling, a bounded number of heads per tick, and one KEL gather per issuer per tick, so a stale issuer with thousands of registries costs one gather a tick and not thousands. Kept on disk rather than in memory because the backlog to survive is the size of a full batch, which can be 16 MB and thousands of heads, and a cap sized for memory is the defect. It stays bounded, because the Registrar is untrusted: if the retained heads would pass the count or byte cap, the Observer opens the subscription's gap instead of dropping a head, and recovery unsubscribes and subscribes again, so the Registrar's full batch 1 delivers every head afresh. That is the bounded refetch the protocol offers, and the resync interval paces it. A retry ends when its head verifies and extends the held chain, which clears the gap; when it fails for a reason that is not retryable, the registry stays gapped and the verifier keeps refusing, because a head that does not verify is still evidence that a newer state exists; or when a later head or a resubscription supersedes it. A restart still resubscribes and clears the retained heads, since batch 1 repeats them. WHAT A VERIFIER IS TOLD WHILE A GAP IS OPEN. Nothing about revocation. A gapped read returns the held chain with gap=true, and verify_current_acdc and the offline admit refuse with e.state.pending.resync.r (OBSERVER_GAP, retryable) before they judge the chain, so a verifier never gets "valid" or "not revoked" from a gapped registry. The reason is that an Observer in a gap holds a head it could not certify as current, and the head it could not verify may be exactly the revocation. Its wording changes from "missed a batch and is resynchronizing" to cover both causes, because a per-registry gap involves no resubscription and the old hint sent an operator looking for the wrong fault. Rejected answering from the held chain with a warning: the issued chain is precisely what a withheld or delayed revocation would leave behind, and fail-closed is the house rule. Rejected resubscribing on every per-registry gap: one stale issuer would gap every registry the Observer holds, every resync interval, turning 2 failures in 96 into all of them. Rejected adding a per-registry read to the Registrar: that is bakobo/witness's protocol to change, the Observer already holds the head that needs judging, and the bytes it lacks are KEL, which it gathers itself.
        The Observer's store is persistent and extend-only and holds no credential = decision:
          nid: 0yw7j8jp
          why: >-
            The Observer keeps, per registry, the newest verified chain, plus the last batch number
            and when it arrived, and keeps them across restarts: after a restart it still refuses a
            chain that does not extend what it held before. F-K7N4 records the stand-in observer's
            in-memory heads as a defect for exactly this reason: a restart would let a
            pre-revocation head back in. It stores registry chains and batch bookkeeping only; it
            never receives, stores or sees an ACDC, a holder AID or a SMAID, so what it holds says
            nothing about who holds or presents what. A registry chain is public, and an unblinded
            one names each credential's SAID in its update events, as it does for every verifier;
            the Observer holds that and no credential body, attribute value or holder. A blinded
            registry hides even the SAID.
        verify_current_acdc answers from the local Observer and nothing else = decision:
          nid: 347crmn4
          why: >-
            A RegistrySource names a configured local Observer. verify_current_acdc verifies a
            presented credential exactly as verify_acdc does, with the credential's TEL taken from
            that Observer instead of from the holder. It refuses, by name, when the Observer has
            never heard of the registry (and fetches nothing), when the Observer is down or
            unreachable, when the Observer's last batch is older than the caller's freshness bound
            F, or when the Observer is in a gap; every one of these is a refusal, never an
            acceptance, and none of them causes Registrar traffic. F is always the caller's
            configuration, with no default, like recency. Far nodes keep the evidence the holder
            presented: a verifier that needs their current state subscribes to their issuers'
            Registrars too, and until then that limit is stated, not hidden (tick ~6h4x). Rejected
            answering from the holder's TEL when the Observer has nothing, which would let a
            withheld revocation through.
          children:
            The Observer answers a verifier over loopback HTTP and a credential it never sees = decision:
              nid: 9xdqkfzx
              why: >-
                The Observer is its own process with its own lockbox (it gathers issuer KELs, so it
                needs one, and one lockbox has one opener). It serves two things on one loopback
                listener: the Registrar's batch callback, and a read of one registry's held chain
                plus when the last batch arrived and whether a gap is open. A verifier's
                RegistrySource calls that read with a registry SAID only, never the credential, so
                the Observer still sees no ACDC. The read answers from the store and nothing else,
                taking the chain, the arrival time and the gap in one snapshot, so a batch that
                commits between them cannot pair an old chain with new freshness. The freshness
                judgment is the verifier's: it compares the last batch's arrival with its own bound
                F, since F is the verifier's policy and not the Observer's. Loopback alone is not
                authentication, because anything that takes the port while the Observer is down
                could serve an old chain marked current (Codex on heti#21). So the verifier sends a
                fresh random nonce with each read, the Observer signs its answer and that nonce
                with its own AID, and the RegistrySource is pinned to that AID and refuses an
                answer that is unsigned, signed by another key, or signed over another nonce. The
                Observer listens on loopback only and refuses any other host at startup.
            The Observer's store is SQLite, owned by one process, and never pruned = decision:
              nid: 8pj9mv50
              why: >-
                A chain is kept per registry and replaced only by a verified extension, across
                restarts, in one SQLite file the Observer locks for its lifetime, the same shape and
                reasons as the Registrar's store (witness this.i @o64bkgtl). Nothing is pruned: a
                registry that went quiet must still be answered, and forgetting a head would let an
                older one back in. Its bookkeeping is the last batch number, its arrival time, the
                current subscription's nonce, a gap flag for the subscription, and a gap flag per
                registry. Rejected heti's lockbox stores for this, which hold key state and
                credentials; a registry cache the verifier queries is a different store with a
                different owner.
            ? An issuer the Observer already holds is refreshed after it announces, and a failed refresh waits for the next resync = decision
            : nid: 9kkwzny9
              why: >-
                MEASURED 2026-11-05 by keri-bench bench-stock at 40,000 credentials (heti fc25249): the Observer, killed at 300 s, never announced again. Its start called add_other for every --issuer-oobi, and for an issuer whose KEL it already held that is a refresh, which failed: the issuer's newest event was short of toad (two of three witnesses were full, @990l7xgs), so no witness's answer was credited, and the one behind the held head was asked for the whole KEL, which timed out. The refusal propagated out of serve and the process exited before announcing. A refresh that cannot complete right now is not a reason to stop serving: the KEL it would refresh is held, the Observer gathers each issuer again whenever a batch needs judging (@6nwugfvw), and a start is already treated as a gap. SO AN ISSUER WHOSE KEY STATE THE LOCKBOX ALREADY HOLDS IS NOT RE-RESOLVED BEFORE THE OBSERVER ANNOUNCES. It is refreshed at each resync, after the announcement, until a refresh succeeds, and a refresh that fails is logged by its code and tried again at the next resync, exactly as an open gap is. An issuer the lockbox has never held still resolves before the announcement, and a failure there still refuses the start, because without its key state the Observer could judge nothing of that issuer's and would announce itself as able to. Rejected retrying inside the start with a longer deadline: at 40,000 events the wait is bounded by the slowest witness, and the harness, like any supervisor, reads a missing announcement as a dead process. Rejected swallowing a first resolution's failure too, which would make a typo in an issuer OOBI a silent Observer that never verifies that issuer.
            An offline presentation is a challenged IPEX grant, carried with the holder's KEL = decision:
              nid: 8wvrnmd3
              why: >-
                Closes why-acdc G18 (tick 6u32), answering Utah SEDI-SDI-06: a face-to-face presentation must not depend on any other network service. The bundle is heti's grant exn (@6me0wc5r) with one widening, a.challenge, and it travels with the holder's KEL in a length-prefixed envelope: two genus-pinned CESR streams carry no boundary a parser can find, and splitting on the second genus code would misread a qb64 value that happens to contain it. Chose the grant over a new bundle format because it already signs the credential, its TEL chain (a.tel), its far nodes (a.far) and its blinders under the presenter's key, and admit already checks presenter-binding (@8sgnrd8g); a new container would re-derive those protections and hand other implementers a second presentation format to learn. Rejected a bearer bundle of credential plus evidence that the holder does not sign: bytes prove what an artifact is, not who conveys it (@8wgrc4ld), and in person a photo of someone else's QR is exactly the attack. The verifier's engagement supplies a fresh challenge and the holder signs it inside the grant, so a recorded presentation cannot be replayed to another verifier or later. Chose a named attribute over writing the challenge into the free-text message m, because a security binding the verifier checks should not share a field with the holder's prose. The holder's KEL rides along because a face-to-face verifier has usually never seen the holder. It is self-certifying, but offline nothing can show it is current, so a rotation after a key compromise is invisible until the verifier is next online; accepted, and the verdict names the holder's key state as presenter-supplied rather than observed. v1 refuses a delegated holder by name rather than carrying a delegator chain. Tradeoffs: the verifier needs its own AID, because a grant is addressed to its recipient; and heti's grant widens again, which costs stock interop as @2ezf0mns already accepted.
              children:
                "Offline freshness is the verifier's own: its Observer's last batch, its last gather of each KEL = decision":
                  nid: 4y3slxc2
                  why: >-
                    Applies @347crmn4 unchanged to the offline case (Daniel, 2026-10-12). The presented credential's TEL comes from the verifier's own Observer, a process on the verifier's device reached over loopback, never from the holder, so withholding a revocation still fails. When the Observer's last batch is older than the caller's freshness bound the presentation is refused by name (OBSERVER_STALE), with the age, so staleness is visible and bounded by the verifier's policy rather than by the holder. Issuer KELs are the verifier's own last gathers within recency, through the fallback @5j6lwe52 already takes when a gather fails retryably. Rejected a dated registry state the holder carries: nothing produces a portable dated statement today, since Observer answers are bound to the reader's nonce and Registrar batches are request-signed to one callback; an Observer is verifier-controlled, so one the holder carries is the holder's claim; and an issuer-signed portable head would be a new wire format plus work in bakobo/witness. Staleness refuses rather than warns because fail-closed is the house rule; a verifier that will accept older state says so with a larger freshness bound. Tradeoffs: the verifier must be provisioned before it goes offline, with issuer OOBIs resolved, schemas cached and its Observer subscribed to the registries it expects, and a credential from an issuer it never synced is refused, as an mDL reader refuses a licence from an authority whose certificate it lacks. Far nodes keep presenter-supplied TEL (~6h4x), as online.
                Engagement and framing are heti's own, sealed to an ephemeral key; ISO 18013-5 lends only its BLE chunking = decision:
                  nid: 0d2clccd
                  why: >-
                    The verifier shows one QR, the engagement: a version, its AID, a 128-bit challenge, an ephemeral X25519 public key, and the return channels it offers (QR, or BLE under a named service UUID). The holder seals the presentation to that ephemeral key with a libsodium sealed box, the primitive blinding.py already uses, so an animated QR filmed over a shoulder or BLE sniffed in range discloses nothing; ephemeral rather than the verifier AID's key, so a later compromise of that key cannot open recorded presentations. QR return path: multipart BC-UR (ur:bytes, fountain-coded), because frames are missed in practice and fountain coding decodes from any sufficient subset in any order, and because air-gapped wallets already ship encoders in Swift, Kotlin, JS and Rust that other parties can reuse; rejected a numbered-frame scheme of our own, which needs every frame and gives implementers nothing to reuse. BLE: the verifier is the GATT server advertising the engagement's UUID and the holder writes to it, borrowing ISO 18013-5's characteristic layout (state, client-to-server, server-to-client, each chunk led by a continuation byte). Rejected adopting 18013-5 device engagement and session encryption wholesale: its engagement is CBOR binding a P-256 ephemeral key into an mdoc SessionTranscript and its session data carries an mdoc DeviceResponse, so a CESR payload inside it is not conformant and a stock mDL reader still could not read it. Reuse would buy no interop and would add a second curve, CBOR, and a transcript that duplicates the challenge binding the grant already signs. What 18013-5 would buy is a published security analysis of the engagement; the sealed-box design approximates it without that pedigree, accepted for a prototype. Stated limit: the engagement is unsigned, so the holder does not authenticate the verifier, as in 18013-5 when its optional reader authentication is off.
    ? Reader-facing docs are written for a developer with no project context, and mechanical checks hold them to the code = decision
    : nid: 587u3nkp
      why: >-
        Two cold readers (codex and kimi, 2026-12-16) given only heti's docs found the README assuming KERI knowledge, the guide citing this.i ids and private references a reader cannot follow, an API contract titled proposed with sections marked shipped, an HTTP example that signs no body beside caveats pages away, and a confirm() signature the code had outgrown. Daniel read the docs cold the same day and judged them an AI's notes to another AI. So the pages a user reads (the README, docs/ outside docs/history/, and the published site built from them) are written for a competent Python developer who has never met KERI: they derive from this tree but never cite its ids, tick marks, section numbers or private names, every cross-reference is a link that says what is there, and each fact has one home that other pages link to. Drift is held by tests rather than by care: pages that show code run in the suite with their printed output compared, reference signatures and the error table are generated from the code, every public name must appear in the reference, every API name in prose must resolve, and the strict site build fails on a broken link. Working papers (tranche plans, test strategies, the anchored contract) move unrewritten to docs/history/ and stay off the site. Rejected generating the API reference from docstrings for now: it would pull every docstring in src/ into the rewrite. Rejected leaving the design records in place: a newcomer cannot tell a superseded plan from today's API. Tradeoff: a public-surface change now owes its guide an update in the same change, and some prose claims (design rationale, deployment advice) are still checked only by people and by rerunning the committed cold-reader prompt before a release. Approved by Daniel Hardman 2026-12-16 (Q-FF56, Q-T06N, Q-R7KT, Q-Y7MG, D-YXHS).
