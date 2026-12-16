# Error codes

Every error code heti can raise, with the message it carries and, where heti has one, its suggested fix. [Handle errors](../guides/errors.md) explains how codes are built and how to test them. This page is generated from the code by `scripts/docs-reference`.

Messages may contain placeholders, such as `{aid}`, which the error fills in when it is raised.

## What you passed or were sent

Codes beginning `e.input`.

| Code | Message | What to do |
|---|---|---|
| `e.input.conflict.qr-part.f` | That QR part belongs to a different presentation. |  |
| `e.input.format.acdc.bytes.f` | Those bytes don't read as an ACDC I can verify. | verify_acdc takes one ACDC in any serialization SerderACDC parses, genus-pinned or bare. Registry events and key events are different artifacts with different verbs. |
| `e.input.format.acdc.edges.f` | That credential's edge section is not shaped like one, so I refuse it. | A malformed shape is refused whatever the operators around it would have said. |
| `e.input.format.acdc.f` | The credential you asked for does not fit the schema you named, so nothing was issued. | The schema is the issuer's own promise about shape, so this is checked before anything anchors. |
| `e.input.format.algorithm.f` | That is not a signing algorithm I can mint with. | An algorithm is stated at mint and cannot be rotated away from, so an unrecognised one is refused rather than quietly replaced with the default — a facet signing with an algorithm nobody chose is the whole hazard the knob exists to avoid. |
| `e.input.format.alias.f` | I could not make an alias out of that, so nothing was named. | An alias needs a role at least — what this identifier is for, in a word or two — and a subject unless it is your own. Punctuation and spaces are fine to type; they are smoothed out on the way in, but something has to survive them. |
| `e.input.format.alias.flag.f` | That flag cannot go on that alias, so nothing was changed. | The flags are single digits, and heti knows 0 unverified, 1 pairwise, 4 unfit, 5 second-hand, 6 test, 7 do-not-use, 8 retired and 9 compromised. Run `flags <alias>` to see what is on one now and what would clear it. |
| `e.input.format.archive.f` | That file is not an archive I can read, so I restored nothing. | A truncated download and a file that was never an archive look the same from here. Check the file is the whole one, and that it is the file you meant. |
| `e.input.format.archive.foreign.f` | That is an archive, and it is not a heti lockbox backup. | Every heti backup carries a manifest saying so, and this one does not. Check that the path names the archive `back_up` wrote rather than another zip file. |
| `e.input.format.asof.position.f` | A sequence number cannot position a credential that does not name its registry. | Position it by the TEL event's SAID, which belongs to exactly one registry. verdict.as_of already records SAIDs. |
| `e.input.format.asof.unneeded.f` | You supplied a registry position for a credential this verification never judged. | Give positions only for the near credential and reached registry-backed far nodes. |
| `e.input.format.batch.f` | That batch does not have the shape a Registrar sends, so I ignore it. |  |
| `e.input.format.ble-chunk.f` | That is not a BLE presentation chunk I can read. |  |
| `e.input.format.ble-reply.f` | That is not a BLE presentation reply I can read. |  |
| `e.input.format.command.f` | I could not read that command, so I did nothing. | Type `help` inside the session, or run `heti --help`, to see every command and the shape it takes. |
| `e.input.format.command.verb.f` | That is not a command I know, so I did nothing. | Type `help` to see every command and what it does. |
| `e.input.format.config.f` | Your heti settings are not readable as TOML, so I did nothing with them. | Open that file and fix the line it names. heti only ever reads this file — nothing here has changed it, and there is nothing to undo. |
| `e.input.format.config.witnesses.f` | Your heti settings do not say which witnesses they mean, so I did nothing with them. | The shape is a `[witnesses]` table with `oobis = ["<address>", ...]` and `toad = <n>`, where an address is what `witness <url>` takes and the toad is how many of them must receipt a key event. A set carries its threshold, because a set without one is not something heti will choose on your behalf. |
| `e.input.format.contact.aid.f` | That isn't a well-formed identifier, so there is nothing for me to write down. | An address-book entry is made from an identifier. A URL is `add_other`'s to resolve. |
| `e.input.format.contact.trans.f` | That identifier can rotate its keys, so the identifier alone tells me nothing about it. | Resolve its OOBI instead — that is what establishes a transferable identifier's key state. Writing one down with nothing resolved is for an identifier that carries its own key, where there is no key state to learn. |
| `e.input.format.covered-comp.dup.f` | The signature covers one component twice, so I can't rebuild what was signed. |  |
| `e.input.format.delivery.f` | Those bytes are not something I can carry, or not something I can read as an artifact. | The courier moves the artifacts the ceremony verbs produce, unchanged, and checks only that bytes are a message — what they mean is the ceremony's to judge, exactly as it is for bytes carried by hand. |
| `e.input.format.digest.f` | I couldn't read the Content-Digest header. | RFC 9530 carries it as an RFC-8941 dictionary of byte sequences, and heti computes sha-256 and sha-512. |
| `e.input.format.egress.range.f` | An entry in the egress allowlist is not a network range, so I did not build the policy. | Name each range in CIDR form with its host bits clear, such as 10.0.0.0/8 or fd00::/8. |
| `e.input.format.engagement.f` | That is not an offline engagement I can answer, so I did not present anything. |  |
| `e.input.format.evidence.f` | I couldn't parse the evidence stream, and reading further wouldn't help. | A stream that merely ends early is a different problem — that one is worth retrying. |
| `e.input.format.exchange.nest.f` | A message you asked me to nest is not one I can carry, so I signed nothing. | Pass each nest as the bytes of one message with its attachments, the way a heti verb returned it or a peer sent it. |
| `e.input.format.farnode.unneeded.f` | You presented a far node the credential does not rest on, so I refuse the bundle. | Present each credential the edges reach, once. Evidence nobody asked for is either a mistake or a probe, and I will not guess which. |
| `e.input.format.grant.f` | That is not an IPEX grant I can act on, so I stopped before judging anything. | A grant is one signed /ipex/grant exchange whose a section names the credential under `o`, as a one-item list, and its whole registry chain under `tel`, each named artifact riding as a nested substream with a matching SAID. This refusal is about the envelope; nothing inside it was judged. |
| `e.input.format.header.dup.f` | The request names one header twice in different cases, so I can't tell which value was signed. | Combine the repeated header lines into one before verifying. |
| `e.input.format.identifier.f` | That value is not an identifier I can recognize, so I drew nothing for it. | A pill drawn from a value nothing could parse would be a picture of a value that is not there, so none is drawn at all; `whois <alias>` prints what this lockbox holds, whole. |
| `e.input.format.key.f` | The signature names a key I can't read. |  |
| `e.input.format.member.absent.f` | That roster doesn't name this identifier, so there is nothing here for it to sign. | `members` is every member INCLUDING this one. Adding you silently would make the identifier depend on which member typed the command, which is the fork sorting the roster exists to close. |
| `e.input.format.member.dup.f` | You named the same member more than once, and I won't count one key-holder twice. | keripy derives an identifier for a roster like this without complaining, so the refusal is mine. |
| `e.input.format.member.keys.f` | One of the members you named has more than one signing key, so it cannot contribute one. | This is what refuses a group inside a group. Name one of that group's own members instead, or a single-signature identifier. |
| `e.input.format.member.leaver.f` | You named somebody as departing who holds no rotation authority here to give up. | Departure is a member leaving. Somebody who was never here, or who has already left, cannot leave again — and a member who only ever held signing authority is removed by leaving them out rather than by departing. |
| `e.input.format.member.leaving.f` | You named the same member as both departing and staying, so I can't tell which you meant. | `members` is who remains afterwards. A departing member does not belong there — heti adds their key to the signing list itself, at weight zero, which is what lets their own commitment count toward the rotation on their way out. |
| `e.input.format.nested-said.f` | This nested `d` cannot be issued safely under its schema. | Use a schema-declared credential block for this field, or rename the application field. |
| `e.input.format.nonce-seal.f` | That AID or challenge nonce is malformed, so I cannot check its KEL seal. |  |
| `e.input.format.observer.read.f` | A registry read must name one registry by its identifier and carry one nonce of 16 to 64 base64url characters for me to sign over. |  |
| `e.input.format.observer.url.f` | An Observer is a process you run beside the verifier, so I only read one over loopback. | Run the Observer on the same machine as the verifier and point the source at it there. |
| `e.input.format.oobi.aid.f` | That address names an identifier and a role, not a document, so it holds no schema. | Resolve an identifier with add_other or learn_witness (`resolve` or `witness` on screen). A schema's OOBI names its SAID and nothing after it. |
| `e.input.format.oobi.data.f` | That address serves a document, not an identifier, so there is no key state in it. | Learn the schema from it with resolve_schema (`schema learn` on screen). An identifier's OOBI may also name a role, as in /oobi/<aid>/witness, which removes the ambiguity. |
| `e.input.format.oversize.f` | That answered with more than I will hold, so I stopped reading and learned nothing. | This bound is a guard against a source that answers with an unbounded amount of data; it sits well above any real key history. If you meant to point at something this large, it is not something heti can read. |
| `e.input.format.passcode.f` | That passcode is not in the format heti generates. | A passcode is 21 base64 characters, made with new_passcode() (or kli passcode generate) when the lockbox was created. heti does not take a password or phrase a person chose. |
| `e.input.format.presentation.f` | That presentation opened, but its contents are not a grant and a key history. |  |
| `e.input.format.proposal.f` | That isn't a group proposal I can read, so I stopped before deriving anything. | A proposal is what propose_group() and join_group() both produce: keripy's own /multisig/icp exchange message, endorsed by the member who signed that copy and carrying the inception event with its attachments, genus-pinned. |
| `e.input.format.qr-part.f` | That is not a QR presentation part I can read. |  |
| `e.input.format.recovery-code.f` | That recovery code is not one heti generated. | Use the 32-character code shown when the lockbox was created, kept on paper. |
| `e.input.format.registry.f` | The registry evidence does not verify, and reading it further would not help. | The cause is the verifier core's own sentence. A merely missing anchor is a different, retryable condition (e.state.pending.anchor.r); this one is permanent. |
| `e.input.format.request-url.unsigned.f` | This request URL has a query or fragment that its KERI signature cannot cover. | Pass a URL without a query or fragment; this dialect signs only its path. |
| `e.input.format.request.f` | That isn't a delegated establishment event, so there is nothing here to approve. | A request is what OwnFacet.approval_request() produces: the delegated event with its controller signatures, genus-pinned. |
| `e.input.format.resource.f` | The Signify-Resource isn't a valid AID. |  |
| `e.input.format.rules.f` | That rules value is not a SAID, so I won't issue a credential that points at it. | I can't check what a SAID names — a governing framework lives somewhere I haven't looked — so checking that it IS one is the whole of what I can do, and the schema won't do it for me: a schema saying only "type": "string" accepts anything. Pass the rules block itself with compact_rules=True and I'll derive the SAID instead. |
| `e.input.format.schema.dialect.f` | That schema is not JSON Schema 2020-12, so I won't check a credential against it. | Whoever published the schema has to publish it again declaring https://json-schema.org/draft/2020-12/schema, or declaring no $schema at all. Its SAID covers $schema, so this one cannot be corrected in place. |
| `e.input.format.schema.f` | That schema does not address itself, so I won't store it. | Compute the $id over the schema with the $id field empty, which is what makes the name tamper-evident. keripy's Schemer does this for you. |
| `e.input.format.seal.f` | That is not a seal shape I can anchor, so I stopped before writing anything. | An interaction event is permanent, and a seal nobody can resolve is worse than no event. |
| `e.input.format.secret.f` | That secret is not in the format heti generates, so I won't key an archive with it. | The archive holds everything the lockbox holds, so its secret is held to the passcode's format: make one with new_passcode(), or leave the secret out to use the lockbox's own passcode. |
| `e.input.format.sig.f` | I couldn't parse the Signature header. |  |
| `e.input.format.sig.input.f` | I couldn't parse the Signature-Input header. |  |
| `e.input.format.sig.label.f` | The Signature-Input and Signature headers must carry exactly one matching signature label. |  |
| `e.input.format.sig.value.f` | The Signature header's value isn't a byte sequence, so there is no signature to check. | RFC 9421 carries the signature as an RFC-8941 byte sequence, wrapped in colons. |
| `e.input.format.signed-acdc.f` | Those bytes do not contain one signed ACDC, so I cannot verify them. |  |
| `e.input.format.signify-bran.f` | I cannot derive Signify keys from a malformed recovery bran. |  |
| `e.input.format.witness.absent.f` | You asked me to cut a witness this facet has not designated. |  |
| `e.input.format.witness.aid.f` | One of the witnesses you named isn't a well-formed identifier. | A witness is named by its AID, not by a URL or an alias. |
| `e.input.format.witness.dup.f` | You named the same witness more than once, and I won't count it twice. |  |
| `e.input.format.witness.overlap.f` | You asked me to cut and add the same witness in one rotation. | If you meant to keep it, leave it out of both. |
| `e.input.format.witness.trans.f` | A witness has to be non-transferable, and one you named can rotate its keys. | You can see this in the AID's own derivation code, which is why I can refuse before asking anyone. |
| `e.input.format.witness.url.f` | A witness is named here by its identifier, and an address is not one. | Run `witness <url>` first: it learns where that witness lives and prints the identifier to name here. |
| `e.input.missing.asof.f` | I have no registry position at which to judge that credential. | Give the rule a position for every registry-backed link it judges. |
| `e.input.missing.blinder.f` | The blinded registry needs its disclosed state before I can judge the credential. | Ask the holder for a grant, which carries the disclosures, or supply them with verify_acdc(blinders=) or admit(blinders=). |
| `e.input.missing.confirmation.abandoned.f` | That was not the word abandoned, so that identifier's future is untouched. | Run `abandon <alias>` again and type abandoned at the prompt, if giving up that identifier's future for good really is what you want. |
| `e.input.missing.confirmation.f` | That was not the word confirmed, so nothing was recorded. | Run `confirm <alias>` again once you have compared the full value over a channel you trust, and type confirmed at the prompt. |
| `e.input.missing.confirmation.forgotten.f` | That was not the word forgotten, so this lockbox still keeps that credential. | Run `forget <said>` again and type forgotten at the prompt. Forgetting drops your own copy and revokes nothing, so whoever else holds it is unaffected either way. |
| `e.input.missing.confirmation.passcode.f` | The passcode was not confirmed, so the lockbox was not created. | Run `create <path>` again, and copy the passcode exactly as shown. It is case-sensitive. |
| `e.input.missing.confirmation.recovery-code.f` | The recovery code was not confirmed, so the lockbox was not created. | Run `create <path>` or `recovery` again, and copy the code exactly as shown. |
| `e.input.missing.confirmation.recovery-code.legacy.f` | The recovery code was not confirmed, so it was not set on this lockbox. | Run `recovery` again and copy the code exactly as shown. |
| `e.input.missing.covered-comp.f` | The request is missing something the signature covers, so I can't rebuild what was signed. |  |
| `e.input.missing.digest.f` | The request carries a body, but the signature doesn't cover a digest of it, so signing would leave the body unprotected. | Add content-digest to the covered components. |
| `e.input.missing.evidence.asof.f` | The presented registry evidence does not reach that position. | Present the TEL through that position. A TEL cut short cannot stand in for one that reaches it. |
| `e.input.missing.evidence.f` | You asked me to verify with no materials at all, so there is nothing to replay. | Gather key state for this AID first, or pass evidence you already hold. |
| `e.input.missing.evidence.farnode.f` | That credential rests on another you did not present, so I cannot judge its edges. | Present the far node with its registry evidence, as (acdc, tel), alongside the others. A far node's own edges need their far nodes too. |
| `e.input.missing.evidence.registry.f` | The issuer's key history anchors registry updates that were not presented, so I cannot say where that credential stands now. | Present the registry's whole chain as it stands now, or judge the credential as of a recorded position with as_of. |
| `e.input.missing.evidence.registry.seal.f` | The issuer anchors that registry's events without naming the registry, so I cannot tell whether any of its updates were withheld. | Judge the credential as of a recorded position with as_of, or have the issuer anchor registry events as {i, s, d} event seals. |
| `e.input.missing.genus.f` | A segment doesn't say which CESR genus it speaks, so I would have to guess at its framing. | Prefix each segment with the KERI/ACDC genus-version code; guessing drops signatures silently instead of failing. |
| `e.input.missing.issuee.f` | That credential hides whether it names an issuee, so I cannot tell who may present it. | Present the credential with its issuee disclosed: the attribute section expanded, or an aggregate's element 1 revealed, as heti's disclose always does. |
| `e.input.missing.issuee.farnode.f` | That credential's chain rests on one whose issuee is hidden, so I cannot tell which rule its edge applies. | Present the far node with its issuee disclosed: the attribute section expanded, or an aggregate's element 1 revealed. |
| `e.input.missing.key.f` | The signature carries no keyid and you supplied no key, so I have nothing to verify against. | Pass the signer's public key as expected_key, or have the signer carry it inline in keyid. |
| `e.input.missing.registry.f` | That credential names no registry, so it has no registry state to read or change. |  |
| `e.input.missing.resource.f` | The request has no Signify-Resource header, so I don't know whose signature to check. |  |
| `e.input.missing.sig.f` | The request has no Signature header, so there is nothing to verify. | Sign the request and send the signature in a Signature header. |
| `e.input.missing.sig.input.f` | The request has no Signature-Input header, so I don't know which components were signed. |  |
| `e.input.missing.sig.label.f` | The signature headers carry no entry for the label I need. |  |
| `e.input.range.acdc.oversize.f` | The credential you handed me, or its registry evidence, is larger than I will read. | A credential is a few kilobytes. Present the credential and its registry chain themselves, not a stream that carries more than they do. |
| `e.input.range.asof.f` | You supplied more registry positions than one chain can use. | Supply one position for each registry-backed credential this verification reaches. |
| `e.input.range.ble-message.f` | That BLE presentation exceeds the message size limit. |  |
| `e.input.range.blinder.f` | The disclosed blinded state is too large to inspect. |  |
| `e.input.range.exchange.body.oversize.f` | That exchange's body would be larger than one KERI message can be. | The route, the recipient and the attributes are the body; shorten the attributes, or move what can travel as a nested message out of them. |
| `e.input.range.exchange.oversize.f` | That exchange would be larger than I will build. | Carry fewer or smaller nested messages, and send the rest in another exchange. |
| `e.input.range.farnode.oversize.f` | One of the far nodes you handed me is larger than I will read. | A real credential is a few kilobytes, and a registry chain grows only with its acts. Present the far node itself, not a stream that carries more than it. |
| `e.input.range.farnodes.f` | You handed me more far nodes than I will verify for one credential. | Present only the credentials this one's edges actually rest on. |
| `e.input.range.grant-age.f` | That grant is older than I am willing to hold an unfinished one, so I have not kept it. | A grant short of its sender's threshold is held only for a window, because holding one for ever is how a replay gets a second chance. Ask the sender to grant again — a fresh grant starts a fresh window. Raise `retention` on the lockbox, or on the call, if the people signing genuinely need longer than the window allows. |
| `e.input.range.grant.body.oversize.f` | That grant's exchange would be larger than one KERI message can be. | The body holds the message and one SAID per registry event conveyed, so a shorter message is the usual remedy; a credential from a very busy registry may not fit beside a long one. |
| `e.input.range.grant.oversize.f` | That grant is larger than I will read. | Convey one credential and its bounded far evidence in one grant. |
| `e.input.range.issuance.f` | The content you asked me to build a credential from is larger than I will build. | A credential is a few kilobytes and a few levels deep. Carry a large payload, such as an image or a document, as a digest the credential names rather than as the payload. |
| `e.input.range.kel.f` | A source sent more than I will read for one key history, so I stopped reading. | An identifier with ten thousand events is an order of magnitude inside the bound, so an answer this large is not a key history. Another source can still answer. |
| `e.input.range.passcode.f` | That passcode is too short to protect a lockbox, so I won't build one around it. | This is checked when the lockbox is created, which is the only moment the choice is still free. |
| `e.input.range.qr-message.f` | That QR presentation declares a message over the size limit. |  |
| `e.input.range.roster.f` | That would leave the group with nobody holding rotation authority, which abandons it. | Abandonment is a one-way door with no undo anywhere in the protocol, so it is its own verb rather than something you can reach by getting a roster wrong. Leave at least one member holding rotation authority. |
| `e.input.range.signed-acdc.f` | This signed ACDC would be too large for its verifier to accept. |  |
| `e.input.range.signify-kel.f` | I cannot accept a KERI 1.x key history larger than one MiB. |  |
| `e.input.range.sith.f` | That signing threshold cannot be met by the members you named. | A group that can never sign can never rotate out of it either, and the threshold goes into the inception event permanently. With weights, name exactly one per member. |
| `e.input.range.toad.f` | That witness threshold cannot be met by the witnesses you named. | With witnesses designated the threshold is between 1 and their number; with none it is 0. heti will not compute one for you — it is a security decision. |

## Material that failed verification

Codes beginning `e.proof`.

| Code | Message | What to do |
|---|---|---|
| `e.proof.aggregate.f` | The credential's aggregate does not derive the identifier it claims, so I refuse it. | This is the disclosed form disagreeing with itself. Ask whoever presented it for the credential again. |
| `e.proof.anchor.f` | The only seal for that artifact sits in somebody else's key history, and an endorsement is not a commitment. | Only a seal in the issuer's own KEL commits the issuer. Anyone can seal somebody else's SAID into their own history, and it proves nothing about the issuer. |
| `e.proof.anchor.shape.f` | The issuer's key history names that credential only in a seal of the wrong shape, so it does not commit it. | Only the issuer can fix this, by anchoring the digest seal {d} of the credential's SAID in its own key history. |
| `e.proof.attributes.said.f` | That attribute block doesn't address itself, so I stopped rather than quietly relabelling it. | Supply a `d` derived from the block's most compact form in its own encoding. At issuance, a schema-declared SAID slot may be left empty for heti to fill; otherwise remove `d` or supply its correct value. At verification, ask for the correctly addressed block. |
| `e.proof.binding.f` | The registry evidence does not bind the credential you presented, so I refuse the substitution. | v2 ACDCs are unsigned; the anchored td and the ACDC's rd are the issuer's only commitments to the credential, and evidence that fails them proves a different credential's state, not this one's. |
| `e.proof.binding.presentation-registry.f` | The presentation registry disagrees with an identity source, so I refuse the presentation. | Present Core and, for a county presentation, Residence with an expanded a.rd naming the same registry as the holder's presentation. |
| `e.proof.binding.sedi-age-identity.f` | That age credential does not bind itself to a Core identity, so I refuse it. | Present an acg Age whose expanded coreIdentity edge names Sam Smith's Core schema with E1E among its operators. |
| `e.proof.binding.sedi-guardians.f` | That Core's guardians group does not name guardianships the way SEDI does, so I refuse it. | Group up to four guardianship edges, first to fourth, under AND or OR, each naming the SEDI guardianship schema with NI2I. |
| `e.proof.binding.ward-authority.f` | The ward authorization rests on a guardianship its ward's Core does not name, so I refuse the graph. | Issue the authorization against the live guardianship named by the ward's Core. |
| `e.proof.binding.ward-dates.f` | The guardianship a ward authorization rests on does not disclose readable dates, so I cannot hand back when it holds, and I refuse the graph. | Present the guardianship with its issuedDate block, and its expirationDate block if it has one, disclosed. |
| `e.proof.binding.ward-issuee.f` | A guardianship this Core's guardians group names does not name the Core's issuee as its ward, so I refuse the graph. | Disclose the guardianship's ward, and use a Core issued to that AID whose guardians group names the guardianship. |
| `e.proof.blind.f` | The disclosed registry state does not verify, so I cannot judge the credential. | Present the blinded state block that reproduces the registry head's commitment. |
| `e.proof.chain.edge.f` | An edge in that credential's chain does not hold, so I refuse it. | The far nodes were read and judged; the relation the edge's operator or schema pin demands is not there. Presenting the same evidence again will not change it. |
| `e.proof.checksum.qr-message.f` | The assembled QR presentation does not match its checksum. |  |
| `e.proof.claim.proofing-datetime.f` | The signed ACDC does not disclose a valid timezone-aware proofing datetime. |  |
| `e.proof.claim.signed-acdc.f` | The signed ACDC does not disclose a valid issuee and challenge nonce. |  |
| `e.proof.credential.evidence.f` | I cannot verify that credential and its issuance evidence. |  |
| `e.proof.credential.issuee.f` | I cannot hold a credential issued to a different AID. |  |
| `e.proof.credential.registry.f` | That credential could have named a registry and did not, so a direct seal does not commit it. | Issue it through a registry and present that registry's evidence with it, or issue it under a schema whose top level lists no rd and closes with additionalProperties false. |
| `e.proof.credential.schema-binding.f` | I cannot match that credential to a valid supplied schema. |  |
| `e.proof.endorsement.sig.f` | A segment's endorsement doesn't verify, so I can't tell who supplied it. | An unattributable segment still verifies as bytes; it just counts toward no threshold. |
| `e.proof.event.chain.f` | A key event's prior digest doesn't match the event it claims to follow, so the chain breaks. | Unlike a missing predecessor, this one is decided against events already in hand: no later arrival repairs it. |
| `e.proof.event.sig.f` | A key event's controller signature doesn't verify, so the key history isn't authentic. | A caller that doesn't care which way an event failed can match the prefix `e.proof.event.` instead. |
| `e.proof.grant.challenge.f` | That grant does not answer the challenge I showed, so I won't admit it. | An offline presentation signs the verifier's challenge into the grant. A grant with another challenge, or none, was made for some other engagement, and admitting it would let a recorded presentation be replayed. Show a fresh engagement and ask the holder to present again. |
| `e.proof.grant.recipient.f` | That grant is addressed to somebody else, so I won't admit it. | A grant is signed for one recipient. Admitting one addressed elsewhere would let any party that saw it relay another party's presentation as if it had been made to them. Ask the presenter to grant to this facet. |
| `e.proof.grant.threshold.f` | That grant does not carry enough of its sender's signatures, and offline I cannot wait for the rest. | Online, a short grant is held while the rest of a group's endorsements arrive. A face-to-face presentation has no later delivery, so it must arrive fully signed. |
| `e.proof.kel.presenter.f` | The key history that came with the presentation does not establish the presenter, so I cannot check who signed it. | An offline presentation carries the holder's own KEL, because the verifier has usually never seen the holder. It must be the sender's complete, validly signed and witnessed history, naming no other identifier; a delegated holder is not supported offline yet. |
| `e.proof.presenter.f` | That credential names an issuee, and the party presenting it is neither the issuee nor the issuer. | Verifying the bytes alone would still succeed — that is what makes a stolen credential dangerous. Presenter-binding is exactly what the IPEX path adds, so it refuses here rather than describing. |
| `e.proof.request.digest.f` | The request body doesn't match its Content-Digest, so I can't treat the body as the one that was signed. |  |
| `e.proof.request.sig.f` | The signature doesn't match the request under the signer's key, so I can't treat the request as authentic. |  |
| `e.proof.rotation.digest.f` | The keys about to be revealed don't re-digest to what this key history committed to. | This usually means the keystore has drifted from the KEL. keripy reports the same situation as a signing-threshold failure, which sends you looking in the wrong place. |
| `e.proof.rules.said.f` | That rules block doesn't address itself, so I stopped rather than quietly relabelling it. | At issuance, leave `d` empty or drop it and I'll fill the slot; supply it and I'll hold you to it. At verification, ask for the correctly addressed block. |
| `e.proof.schema.f` | The credential does not validate against the schema it names, so I refuse it. | The schema is part of what the issuer committed to, so a misfit is evidence about the artifact, not a formatting nit. |
| `e.proof.schema.said.f` | The address I fetched a schema from served a different schema, so I stored nothing. | The bytes that came back address themselves honestly — they are simply not the schema that was asked for. Fetch that other schema by its own SAID if it is the one wanted. |
| `e.proof.seal.presentation.f` | That presentation does not open with this engagement's key, so I cannot read it. | A presentation is sealed to the one-time key in the engagement it answers. One that will not open was sealed for another engagement, or was damaged on the way. Show a fresh engagement and ask the holder to present again. |
| `e.proof.sig.f` | The signature doesn't match the data under the signer's key state. | If the artifact is older than the key state you judged it against, say which place in the key history you mean. |
| `e.proof.sig.grant.f` | The grant's signature does not verify against its sender's current key state, so I won't admit it. | heti checks the current key state on purpose: verifying against the establishment event the signer names would admit keys the controller has rotated away — the superseded-key window. A grant signed before a rotation is dead; ask the presenter to grant again under its current keys. |
| `e.proof.signature.acdc.f` | The issuer's referenced key state does not satisfy this ACDC's signatures. |  |
| `e.proof.signature.reference.f` | The signature names an establishment event that disagrees with the issuer's verified key history. |  |
| `e.proof.signer.signature.f` | The external signer returned a signature that does not verify, so nothing was written. |  |
| `e.proof.signify-kel.f` | I cannot establish a transferable AID from that KERI 1.x key history. |  |
| `e.proof.signify-keys.control.f` | I cannot find an established AID controlled by the derived signing keys. |  |
| `e.proof.signify-salt.seal.f` | I cannot open the sealed AID salt with that recovery bran. |  |

## The condition of what you acted on

Codes beginning `e.state`.

| Code | Message | What to do |
|---|---|---|
| `e.state.conflict.abandoned.f` | This facet was abandoned, so it cannot perform this act. | The old key can still make a raw signature; use a live facet for new acts. |
| `e.state.conflict.acdc.revoked.f` | That credential has been revoked, so I refuse it rather than describe it. | More evidence cannot un-revoke a credential; only its issuer issuing again could. |
| `e.state.conflict.acdc.revoked.farnode.f` | That credential rests on one that has been revoked, so I refuse it. | The credential itself may be unrevoked; what it depends on is not. Only the far node's issuer issuing again could change this. |
| `e.state.conflict.acdc.unissued.f` | That credential's registry does not show it issued, so I will not acknowledge it as an issuance. | If the issuer issues it, admit a grant that carries the registry as it then stands. |
| `e.state.conflict.act.diverged.f` | This group already has a different act in flight at that point in its key history, so signing this one would fork it. | Named for the ACT rather than for any one kind of act, because the fork does not care what the events were: a registry inception and an issuance proposed at the same moment collide exactly as two registry inceptions do. Both members proposing independently is the ordinary way it happens. Agree on one proposal and assemble that. |
| `e.state.conflict.adopted-credential.revoked.f` | I cannot grant a credential its issuer has revoked. |  |
| `e.state.conflict.alias.f` | More than one facet answers to that alias, so I won't guess which you meant. | An alias is a local nickname and was never promised to be unique. Address the facet by its AID. |
| `e.state.conflict.alias.flag.f` | heti keeps that flag up to date itself, so it is not one to edit by hand. | `flags <alias>` says what every digit on a name means and what would clear it. The three that are yours to set are 1 pairwise, 5 second-hand and 7 do-not-use — the ones heti has no way to observe for itself. |
| `e.state.conflict.anchor.superseded.f` | The issuer's recovery superseded the key event that anchored that artifact. | KERI never reinstates a superseded key event, so retrying cannot help. Only the issuer anchoring the same event again in its current key history could restore it. |
| `e.state.conflict.archive.f` | Something is already at that path, and I won't write over a backup nobody asked me to. | Name a path that is free, or say force to write over that one deliberately. |
| `e.state.conflict.attestation.f` | That credential is attested two different ways at once, and I won't choose between them. |  |
| `e.state.conflict.batch.old.f` | I have already taken a batch with that number or a later one, so I ignore this one. |  |
| `e.state.conflict.batch.subscription.f` | That batch belongs to a subscription this Observer no longer holds, so I ignore it. |  |
| `e.state.conflict.blind.proposal.f` | That proposal's blinded update doesn't commit to what the proposal says it does, so I won't sign it. | A blinded update names nothing in the clear, so the salt is the only way a member can see what it commits to. A proposer chooses the update and the credential both, and this is the check that they agree. |
| `e.state.conflict.context-copy.f` | This context already owns a copy that was not among the copies offered, so I will not bind it a second one. | Offer the copy this context owns, or present under a different context. |
| `e.state.conflict.copy-claim.r` | Another act claimed that copy while this presentation was claiming it, so no grant was returned. | Retry: the next attempt chooses another fresh copy. |
| `e.state.conflict.copy-credentials.f` | That identifier holds more than one credential of this schema, so I cannot tell which is its copy. | Forget the extra credential, or leave this identifier out of the copies offered. |
| `e.state.conflict.credential.prefix.f` | More than one credential starts with that, so I won't guess which you meant. | Type more of it — the ones that matched differ somewhere past what you typed. `credentials` lists every one this identifier keeps. |
| `e.state.conflict.delegation-forbidden.f` | That delegator forbids delegation, so its seal approves nothing. | DND is fixed at the delegator's inception, so no approval from it can ever count. Incept again naming a delegator that allows delegation. |
| `e.state.conflict.delegator.f` | That request asks a different identifier to approve it, so this one will not. | A delegated inception commits its delegator's AID, so this cannot be repointed — the delegatee has to incept again against the right delegator. |
| `e.state.conflict.derivation.f` | I derive a different event from that configuration, so signing it would fork the group. | An inception that diverges derives a different identifier and announces itself. A rotation cannot, which is why this is checked rather than discovered. |
| `e.state.conflict.duplicity.f` | This identifier's key history forks: two valid, conflicting events share one place in it. | Duplicity is a finding about the controller, not a problem with your request; more evidence cannot unfork a log. The identifier named may not be the one you asked about: a fork in a delegator's key history destroys its delegatee's verifiability just as surely as one in the delegatee's own. |
| `e.state.conflict.ejection.f` | That rotation leaves out a member this group's rotation threshold cannot spare. | Propose a DEPARTURE instead: name them in `departing`, and their key is exposed at weight zero so their own commitment counts toward the rotation while they hold no signing authority. That takes one rotation and their signature. Ejecting them without it takes two — a unanimous rotation that lowers the next threshold first. |
| `e.state.conflict.engagement.spent.f` | This engagement has already been answered, or is being answered now, so I won't admit another presentation under it. | An engagement is one-time: its challenge is answered by one successful admit. Another presentation under it is a replay or a second holder. Show a fresh engagement. |
| `e.state.conflict.facet.members.f` | More than one of your identifiers takes part in that multisig, so I won't guess which is acting. | `use` the identifier of yours that should act, then name the multisig again: the one you are acting as is the one that takes part. |
| `e.state.conflict.facet.mine.f` | That identifier is already one of this lockbox's own facets, so it cannot also be a contact. | If you meant to reach your own facet, `facet(aid=...)` already has it. |
| `e.state.conflict.facet.multisig.f` | That identifier is a multisig, so this is not an act you can perform alone. | That act writes a proposal for the others to review and sign, and `multisig assemble` finishes it once you have their signatures back. |
| `e.state.conflict.facet.notmember.f` | None of your identifiers takes part in that multisig now, so you cannot act for it. | `whois` on it says whether you took part earlier. A removed member keeps the record and loses the right to act. |
| `e.state.conflict.facet.own.f` | That alias names your own identifier, and this act only applies to somebody else's. | `contacts` lists the parties this lockbox has resolved. |
| `e.state.conflict.facet.solo.f` | That identifier is yours alone, so there is nobody to circulate a proposal to. | `identifiers` says which of yours are multisig and which are yours alone, and `use <alias>` switches between them. |
| `e.state.conflict.facet.theirs.f` | That alias names somebody else's identifier, and you can only act as your own. | `identifiers` lists the ones you can act as. |
| `e.state.conflict.file.f` | Something is already at that path, so I wrote nothing. | Name a path that is free, or add --force to write over that one deliberately. |
| `e.state.conflict.gid.f` | That signature is for a different group, so I won't fold it into this one. |  |
| `e.state.conflict.identifier.joint.f` | This identifier is a multisig, so that act has to be proposed rather than performed alone. | The capability exists one verb along. This is not an act heti cannot perform as this identifier — it is one that other people have to agree to. |
| `e.state.conflict.kel.moved.r` | This identifier's key history moved on while its signer was signing, so the signed event was not written. | Retryable: the next attempt builds its event on the new latest one. |
| `e.state.conflict.lockbox.busy.f` | This lockbox is open in this process, and I won't copy a store somebody is writing to. | Close the lockbox first. A coherent copy is only possible when nobody is inside it. |
| `e.state.conflict.lockbox.closed.f` | This lockbox is closed, and I won't quietly reopen one you shut. | Open it again explicitly if you meant to keep working. |
| `e.state.conflict.lockbox.exists.f` | There is already a lockbox here, and I will not write over key material. | Open it instead, or choose a path that holds nothing. |
| `e.state.conflict.lockbox.held.f` | This lockbox is open in another program on this machine. | Stop that program, then try again. heti serializes rotations per identifier inside one process, and that is not a promise it can make across two. |
| `e.state.conflict.lockbox.loop.r` | This lockbox's witnessed work belongs to another event loop, so I stopped before writing. | Drive one lockbox's witnessed AIDs from one event loop, or retry once that loop has ended. |
| `e.state.conflict.lockbox.open.f` | This lockbox is already open in this process, and a second handle onto it can destroy keys. | Share the lockbox you already have; it is safe to use from any thread. |
| `e.state.conflict.lockbox.recovery-code.f` | This lockbox already has a recovery code, and replacing it would strand its next keys. | Use the code recorded when this lockbox was created. |
| `e.state.conflict.member.former.f` | That identifier no longer takes part in this group, so it cannot contribute to what the group does next. | What the group did while it took part is still on record, and the group is still a contact. Only the current members can contribute now. |
| `e.state.conflict.member.moved.f` | A member's keys have moved since this configuration was made, so it derives nothing now. | Nothing repairs a configuration already in circulation — propose the group again. The symptom otherwise is a signature that verifies against an event nobody can name, which is why this is refused where it can still be acted on. |
| `e.state.conflict.not-delegated.f` | That identifier has no delegator, so there is nothing for anybody to approve. | A delegated AID is the digest of an inception naming its delegator, so the relationship cannot be added afterwards. Mint again with delegator= if that is what was wanted. |
| `e.state.conflict.not-sender.f` | That artifact is somebody else's to send, because they are the one who endorsed it. | Send it as the facet that produced it. Carrying somebody else's endorsement would put their name on an act you performed. |
| `e.state.conflict.prior.f` | That rotation follows a different event than this group's latest, so I won't sign it. | Usually a proposal that has been overtaken: somebody assembled a different rotation while this one was in circulation. Nothing repairs it — propose the rotation again. |
| `e.state.conflict.registry.exists.f` | A registry with that identifier is already in this lockbox, and a second one would silently become the first. | keripy treats a repeated registry inception as idempotent and accepts it without complaining, which is right for a replayed event and wrong for a second registry — the group would come away holding the first one believing it was new. A proposal for a registry that already landed is an old one; ask whoever sent it for the current one. |
| `e.state.conflict.registry.f` | The registry evidence conflicts with itself, so no state can be established from it. | Two anchored events at one place, or two registries committing one credential with disagreeing states, are findings about the issuer; more evidence cannot reconcile them. |
| `e.state.conflict.registry.gid.f` | That registry event belongs to a different registry than the proposal names, so I won't act on it. | A member in more than one group holds more than one registry, and an artifact naming the wrong one is well-formed and correctly signed — only its subject is wrong. |
| `e.state.conflict.registry.used.f` | That registry already carries a credential, and each registry holds exactly one. | Incept a fresh registry with incept_registry(), or issue without registry= and heti incepts one for the credential. |
| `e.state.conflict.revoked.f` | That credential is already revoked, and revoking it again would add nothing but noise. |  |
| `e.state.conflict.schema.prefix.f` | More than one schema starts with that, so I won't guess which you meant. | Type more of it — the ones that matched differ somewhere past what you typed. `schemas` lists every schema this lockbox knows about. |
| `e.state.conflict.seal.f` | That proposal's anchoring event doesn't seal the registry event it carries, so I won't sign it. | The seal is what binds a TEL event to the group that issued it, so this is the check the rest of the ceremony rests on: every other verb trusts that a matching anchor implies a matching registry event. A proposer chooses both halves, and nothing else here would notice them disagreeing. |
| `e.state.conflict.signer.keys.f` | That signer's keys cannot serve this identifier. |  |
| `e.state.conflict.signer.local.f` | This identifier's keys are held in this lockbox, so no external signer can be attached. |  |
| `e.state.conflict.trait.f` | This facet's own configuration forbids the event you asked for. | That was fixed when the facet was minted and cannot be rotated away from. |
| `e.state.conflict.witness-change.f` | That rotation changes the delegatee's witness pool too much for me to approve unseen. | This is the attack cooperative delegation exists to stop: an attacker holding the delegatee's pre-rotated keys swaps in witnesses it controls. heti cannot tell that from a lawful migration, so migrate in steps smaller than the prior threshold instead. |
| `e.state.missing.adopted-aid.f` | I cannot hold a credential for an AID this holder has not adopted. |  |
| `e.state.missing.adopted-credential.f` | I cannot grant a credential this AID does not hold. |  |
| `e.state.missing.conceal.f` | There is nothing at that path to conceal, so I won't hand back a disclosure that hid nothing. | `conceal` names paths into the attribute section — `a` for the whole section, `a/<label>` for one sub-block. An aggregate credential is reduced by `reveal` instead, which names wire indices, because an aggregate withholds unless a block is revealed. |
| `e.state.missing.context-credential.f` | The copy this context owns holds no credential of that schema, so I cannot present it here. | Have that schema issued to the copy this context owns, or present under another context. |
| `e.state.missing.credential.f` | This identifier keeps no copy of that credential, so there is nothing here to act on. | Retention happens where a credential is admitted or issued. If it was forgotten, the evidence has to be conveyed again by whoever still holds it. |
| `e.state.missing.endpoint.f` | I don't know where to reach one of the witnesses you named, so I won't designate it. | Resolve that witness's OOBI first. The designation goes into the event permanently, so this is much cheaper to fix now than afterwards. |
| `e.state.missing.facet.f` | This lockbox holds no facet like that. | `facets()` lists what is here; only the owner ever gets that list. |
| `e.state.missing.farnode.standing.f` | A credential in that chain has a registry that does not establish its standing. | Only issued stands and only revoked refuses. A position that states nothing, or states something else, is evidence heti cannot read as either, and more of the same evidence will not change it. |
| `e.state.missing.fresh-copy.f` | None of the copies offered is fresh, so I cannot present to a new context without reusing one. | Get more copies issued and offer them, or present to a context that already owns one. |
| `e.state.missing.issuance.f` | This registry does not currently attest that credential, so there is nothing to revoke. |  |
| `e.state.missing.kel.r` | The evidence doesn't reach that far, so gathering more may answer it. | This is the retryable one: fetch from another source, or ask a source to replay further. |
| `e.state.missing.kel.roleless.r` | That address established no identifier, and since it names no role it may name a document. | If it names a schema, learn it with resolve_schema (`schema learn` on screen). If it names an identifier, try again later; an OOBI that also names a role, /oobi/<aid>/witness/<eid>, removes the ambiguity. |
| `e.state.missing.lockbox.f` | There is no lockbox where you pointed me. | This is not a passcode problem — nothing there was even asked for one. |
| `e.state.missing.lockbox.recovery-code.f` | This lockbox has no recovery code yet. | Call set_recovery, or use the TUI recovery verb, before minting or rotating. |
| `e.state.missing.mailbox.f` | I have no mailbox to reach that party at, so there is nowhere to leave this. | An AID is not an address. Resolve that party's OOBI first — or carry the bytes yourself, since the courier is optional and moves nothing a caller cannot convey by hand. |
| `e.state.missing.oobi.f` | I hold no address for that identifier, so there is nothing to fetch. | Resolve an OOBI somebody hands you for it. Retrying without one would ask the same nowhere twice, and nothing about the entry changes in the meantime. |
| `e.state.missing.parent.f` | The directory that would hold this lockbox does not exist, and I won't create a tree of them. | Create the parent directory yourself, so the location is your decision. |
| `e.state.missing.recovery-code.f` | This act needs the recovery code, and none is held for this lockbox. | Pass recovery= with the code kept on paper, or open the lockbox with it. |
| `e.state.missing.registry.anchor.f` | That registry's inception was never anchored in its issuer's key history, so it does not exist yet for anyone else. | Incept a new registry with incept_registry(); this one cannot be finished from here. |
| `e.state.missing.registry.own.f` | This identifier did not incept that registry, so it cannot issue into it. | Incept the registry from this identifier with incept_registry() and issue into the SAID it returns. |
| `e.state.missing.registry.salt.f` | I hold no salt for that registry, so I cannot blind or unblind its state. | Act on the registry from the lockbox that issued the credential, or from the issuee's, after it has admitted the credential and opened its salt. |
| `e.state.missing.salt.sealed.f` | That proposal carries no copy of the registry's salt that I can open, so I can't tell what it commits to. | The proposer seals the salt to each member's keys as it sees them. A member that has rotated since needs a proposal built after the proposer learned its new keys. |
| `e.state.missing.schema.f` | I don't hold the schema this credential names, so I cannot validate anything against it. | Load it first with Lockbox.learn_schema(). An issuer refuses here before anything anchors; a verifier refuses here before anything is gathered. |
| `e.state.missing.session.facet.f` | No identifier is active, so I don't know in which capacity you mean to act. | Choose one with `use <alias>`; `identifiers` lists the ones you hold. |
| `e.state.missing.session.lockbox.f` | No lockbox is open, so there is nothing for that command to work with. | Open one with `open <path>`, or make a new one with `create <path>`. |
| `e.state.missing.signer.f` | No external signer is attached for this identifier, so I cannot sign for it. | A signer is bound per session: pass it to Lockbox.attach_signer after opening. |
| `e.state.missing.watch.f` | The watcher does not follow this identifier, so it has nothing to tell me about it. | An operator enrols the identifier at the watcher; until then a key-state plan can consult another source. |
| `e.state.pending.agreement.r` | Not enough sources agree yet, so I'm not ready to answer. | Widen the source set, lower the threshold deliberately, or try again once the rest catch up. |
| `e.state.pending.anchor.r` | Nothing in the issuer's key history anchors that artifact yet, so I can establish nothing about it. | Retryable: gather again once the issuer's witnesses have the anchoring event, or once the anchor has actually been written. |
| `e.state.pending.approval.edge.r` | That credential's chain rests on a delegation whose approval I have not seen yet. | Retryable: a delegated identifier names its delegator in its own inception, but only the delegator's anchoring seal says the delegator agreed. Verify again once that approval has been made and its key event has reached me. |
| `e.state.pending.approval.r` | This identifier's delegator hasn't approved its latest establishment event yet. | Retryable, and the remedy is somebody else's act rather than another attempt at this one: send approval_request() to the delegator and hand what it returns to accept(). keripy accepts a delegatee's own event locally, so the facet looks ready before it is. |
| `e.state.pending.batch.backlog.r` | The Observer's batch queue is full, so I have not accepted this batch. | Retry this signed batch after the Observer has judged earlier batches. |
| `e.state.pending.copy-claim.r` | The copy's claim is not in its key history yet, so the grant has not been returned. | Retry once the copy's witnesses are reachable; the same context returns to this copy. |
| `e.state.pending.corroboration.r` | Too few of this identifier's own witnesses answered for me to trust what I learned. | Retryable: a witness that is unreachable now may answer later, and nothing has been written either way. Where a witness is listed as unreachable, resolve that witness's own OOBI first — only a witness can publish its own address, so a newly designated one may be unknown to every other party in the exchange. This is a third quorum: not the receipts an event needs (e.state.pending.witness.r), and not agreement between sources about a state (e.state.pending.agreement.r), but how many designated witnesses replied. |
| `e.state.pending.escrow.r` | An event arrived before the one it builds on, so I'm waiting for the gap to be filled. |  |
| `e.state.pending.establishment.r` | The issuer's verified key history does not yet contain the signature's named establishment event. | Gather the issuer's KEL again after its witnesses have the establishment event. |
| `e.state.pending.freshness.r` | The Observer's last batch is older than your freshness bound, so its registry state may be out of date. | Retryable: the Registrar sends a batch every window, and the next one refreshes it. |
| `e.state.pending.member-keys.r` | This group's members haven't rotated their own identifiers yet, so it cannot rotate. | Retryable, and the remedy is each named member calling rotate() on its own facet, and the others refreshing that contact so they can see it. keripy accepts a rotation like this without a word and leaves it in escrow forever, so the refusal is mine. |
| `e.state.pending.nonce-seal.r` | The named challenge nonce is not yet sealed in that identifier's verified key history. | Gather the citizen's KEL again after its witnesses have the nonce-sealing event. |
| `e.state.pending.observation.r` | My view of a key history is older than the bound you set, so I won't conclude from it. | Retryable: a fresh gather clears this the moment a witness answers. The bound is yours to widen if evidence this old is acceptable to your policy. |
| `e.state.pending.poll.r` | The watcher follows this identifier but has not yet polled it successfully. | Retryable: the watcher's next successful poll answers it. |
| `e.state.pending.prior.r` | This facet's previous act was still short of its witnesses, so I finished that instead. | Retryable, and the retry is clean: nothing is pending any more, so asking again performs your act. |
| `e.state.pending.registry.r` | The Observer has never heard of that credential's registry, so I cannot say it is current. | Retryable: the registry appears once its issuer publishes it and the Observer's next batch arrives. Nothing is fetched from the issuer meanwhile. |
| `e.state.pending.replay.r` | I ran out of time replaying this identifier's key history, so I have not resolved it yet. | Retryable: ask again with the same timeout or a longer one. Each attempt replays only what the one before it did not, so a key history too long for one deadline still resolves in a few, and nothing reaches the address book until one finishes. |
| `e.state.pending.resync.r` | The Observer cannot vouch that its state for this registry is current: it missed a batch, or it holds a newer head for this registry that it has not yet been able to verify. | Retryable: the Observer judges that head again, or resubscribes after a missed batch, and the gap closes once a head for this registry verifies. A head that fails for good keeps it open until the issuer publishes another. |
| `e.state.pending.signatures.r` | This group hasn't collected enough signatures yet, so it has no key state to answer from. | Retryable, and the remedy is somebody else's act: collect the other members' join artifacts and assemble again. A proposed group having an identifier and no key state is a real state rather than an error — existing and having key state are different questions. |
| `e.state.pending.witness.r` | The log isn't witnessed enough yet for me to accept it, so more receipts may settle it. | A witness quorum and a source threshold are different quorums; this is the first one. |

## A capability heti does not offer

Codes beginning `e.feature`.

| Code | Message | What to do |
|---|---|---|
| `e.feature.unsupported.acdc.edges.f` | That credential chains to another through an edge I can't accept without checking it. | Present the credentials its edges rest on with far= and I will walk the chain. Without them, an E1E identity edge is accepted and surfaced on the verdict as `unwalked_edges`, because it constrains the issuee rather than the issuer. |
| `e.feature.unsupported.acdc.edges.operator.f` | That credential's chain uses a rule I cannot evaluate, so I won't pretend it holds. | An operator nobody reduces, or an edge withheld as a SAID, leaves the edge undecided, and undecided is not accepted. |
| `e.feature.unsupported.addressing.time.f` | I can't answer a question addressed by wall-clock time, only by a place in the key history. | Address the question by sequence number or by event SAID instead. |
| `e.feature.unsupported.aid.multisig.f` | The signer has no single key that can sign alone, and this signature carries only one. |  |
| `e.feature.unsupported.aid.nontrans.f` | This identifier can't rotate, so it has no key history for me to replay. | Verify it through heti's ephemeral path, which recovers the key from the AID with no evidence at all. |
| `e.feature.unsupported.aid.trans.f` | The signer is a transferable AID, which I can't verify from ephemeral evidence alone. | Verify a transferable AID through heti's anchored path, which replays its KEL. |
| `e.feature.unsupported.alg.f` | The signature uses an algorithm I don't verify. |  |
| `e.feature.unsupported.archive.f` | That backup was written in a format this build of heti does not restore. | A newer archive needs a newer heti. The archive is untouched, so nothing is lost by the refusal. |
| `e.feature.unsupported.comp.f` | The signature covers a derived component I can't handle. |  |
| `e.feature.unsupported.external-signer.f` | This identifier's keys are held by an external signer, and that act cannot use one yet. | sign_async, grant_async, exchange_async and sign_response_async are the awaited forms of sign, grant, exchange and sign_response; the other verbs are getting awaited forms one at a time. |
| `e.feature.unsupported.genus.f` | The evidence names a CESR genus version I don't speak, so I won't guess at its framing. | Ask the source to replay under a genus this build supports; mis-framing it would drop signatures silently. |
| `e.feature.unsupported.group.direct.f` | This group cannot issue directly until its members can jointly anchor that act. |  |
| `e.feature.unsupported.group.single-signature.f` | This jointly controlled identifier needs a joint signing ceremony for that act. |  |
| `e.feature.unsupported.ipex.f` | That is an IPEX negotiation verb, which I don't speak yet. | heti speaks grant, admit and spurn: issuance and direct presentation. Refusing the rest by name is deliberate, so the deferral reads as a decision rather than a bug. |
| `e.feature.unsupported.issuee.key.f` | I can't hand that issuee its credential's salt, because one of its keys has no form I can seal to. | Issue to an identifier whose current keys are Ed25519. Without the salt the issuee could not show its credential's standing to anybody. |
| `e.feature.unsupported.multisig.sign.f` | Signing as a multisig identifier isn't built yet, so I can't produce this. | Act as an identifier you hold alone for this. `identifiers` shows which are which. |
| `e.feature.unsupported.permissions.f` | I can't keep a restored lockbox private to you on this platform, so I won't restore one here. | Restore on Linux or macOS, where a restored file keeps the permissions it was archived with. |
| `e.feature.unsupported.permissions.filesystem.f` | The disk you chose doesn't keep file permissions, so I won't restore a lockbox there. | Restore onto a disk formatted for Linux or macOS, such as ext4, btrfs or APFS. A FAT or exFAT drive cannot keep a file private to you. |
| `e.feature.unsupported.request-algorithm.f` | This facet's key algorithm cannot be named in the KERI HTTP signature dialect. |  |
| `e.feature.unsupported.response-algorithm.f` | This facet's key algorithm cannot sign an RFC 9421 response that fiki would verify. | Sign responses with an Ed25519 facet; fiki signs and verifies nothing else. |
| `e.feature.unsupported.sedi-profile.f` | That schema claims a SEDI profile I have not reviewed, so I cannot use its profile fields. | Use a pinned SEDI schema, or add a reviewed revision to the verifier's allowlist. |
| `e.feature.unsupported.signify-rotation.f` | I cannot adopt a rotated Signify AID yet. |  |
| `e.feature.unsupported.threshold.nested.f` | That signing threshold has clauses inside clauses, and I don't build groups from those. | keripy would accept this and derive an identifier from it, so the refusal is mine. Flat weights are supported and are what a real vLEI group config uses: ["1/2", "1/2"] is a two-of-two written as weights. |

## A system heti depends on

Codes beginning `e.env`.

| Code | Message | What to do |
|---|---|---|
| `e.env.ble.absent.r` | No verifier advertised this engagement's BLE service before the timeout. |  |
| `e.env.ble.timeout.r` | The verifier did not reply to this BLE presentation before the timeout. |  |
| `e.env.filesystem.f` | The filesystem refused, so there is nothing I can do about it from here. | I didn't decide this one, so the cause above is the operating system's own words. |
| `e.env.filesystem.remote.f` | That path is on a network filesystem, and a lockbox's store cannot be kept safely on one. | Choose a path on a disk attached to this machine. A FUSE filesystem is refused even when it is local, because from here sshfs and an encrypted overlay look the same. |
| `e.env.filesystem.unverified.f` | I could not find out whether that path is on a local disk, so I won't keep key material there. | A lockbox's store must not be on a network filesystem, and where I cannot check, I refuse rather than assume. |
| `e.env.mailbox.timeout.r` | No mailbox answered, so nothing was delivered and nothing was read. | Retryable: a witness unreachable now may answer later, and nothing has been written either way. heti neither retries nor schedules on your behalf, so repeating this is yours to decide — a delivery that failed quietly would be worse than one that stopped. |
| `e.env.missing.tui.f` | The interactive pieces of heti are not installed, so I cannot start the terminal interface. | Run `uv sync --extra tui` in a checkout, or `uv pip install 'heti[tui]'` if you installed heti as a package, and then start heti again. |
| `e.env.observer.unavailable.r` | I could not get a usable answer from the Observer, so I will not conclude the credential is current. | Retryable: an Observer that is down or restarting answers again once it is up. Never read as acceptance. |
| `e.env.oobi.timeout.r` | The OOBI I was given did not answer, so I learned nothing from it. | Retryable: an OOBI that is merely unreachable now may answer later, and heti has written nothing either way. |
| `e.env.registrar.unavailable.r` | I could not reach the Registrar to change this Observer's subscription. | Retryable: the Observer keeps its gap open and asks again; nothing it holds is trusted as current meanwhile. |
| `e.env.signer.timeout.r` | The external signer did not answer before its deadline, so nothing was written. | Retryable: nothing was written, and the next attempt builds its event afresh. |
| `e.env.signer.unavailable.r` | The external signer failed, so nothing was written. | Retryable: nothing was written, and the next attempt builds its event afresh. |
| `e.env.watcher.timeout.r` | A source I asked didn't answer in time. | A source that stays silent is exactly what a second source is for. |
| `e.env.watcher.unavailable.r` | I could not get a usable answer from the watcher, so I learned nothing from it. | Retryable: a watcher that is down, restarting or misconfigured answers again once it is fixed. Never read as acceptance. |
| `e.env.witness.throwaway.r` | I could not stand a temporary witness up, so there is nothing here to point an identifier at. | Run `temp-witness` again — binding a port can fail once and work a moment later. If it keeps failing, run a witness that outlives this session and learn where it lives with `witness <url>` instead. |

## The identity of whoever is asking

Codes beginning `e.id`.

| Code | Message | What to do |
|---|---|---|
| `e.id.invalid.batch.f` | That batch is not signed by the Registrar this Observer is subscribed to, so I ignore it. |  |
| `e.id.invalid.observer.f` | The answer did not come from the Observer I am pinned to, so I will not use it. | Something other than your Observer may be listening on its port. Check which process holds it before trusting any answer from there. |
| `e.id.invalid.passcode.f` | That passcode doesn't open this lockbox. | I won't say whether it was wrong, empty or too short — that would tell someone guessing which half of the guess to keep. |
| `e.id.invalid.recovery-code.f` | That recovery code does not open this lockbox's next keys. | Check the code kept apart from this lockbox and its backups. |
| `e.id.invalid.request.f` | The server refused the request as unauthenticated, and its refusal is unsigned, so I can't trust anything else it says. |  |
| `e.id.invalid.secret.f` | That secret doesn't open this archive. | I won't say whether it was wrong, empty or too short — that would tell someone guessing which half of the guess to keep. An archive is keyed by the lockbox's passcode unless somebody chose otherwise when it was made. |
| `e.id.invalid.signer.f` | The request is signed by a key I don't accept for this request. |  |
| `e.id.invalid.watcher.f` | The answer did not come from the watcher I am pinned to, so I will not use it. | Something other than your watcher may be answering at its address. Trying another source past a forged answer would fail open, so I stop here. |

## Another party's choice

Codes beginning `e.party`.

| Code | Message | What to do |
|---|---|---|
| `e.party.refused.subscription.f` | The Registrar refused this Observer's subscription request. |  |

## A norm heti enforces

Codes beginning `e.rule`.

| Code | Message | What to do |
|---|---|---|
| `e.rule.coverage.f` | The signature covers less than this verifier requires, so I won't accept it. |  |
| `e.rule.coverage.sign.f` | Those covered components leave out one the signature must cover, so I won't sign with them. | Cover signify-resource, @method, @path and signify-timestamp, plus anything else. |
| `e.rule.egress.address.f` | That host is not on the public internet, so I did not connect to it. | If that host really is one of your own witnesses on a private network, name its range in the egress allowlist. There is no switch that turns the check off. |
| `e.rule.egress.f` | This deployment's egress policy does not permit that address, so I did not contact it. | The policy is the one this lockbox was opened with. If that host should be reachable, widen the policy and try again. |
| `e.rule.expired.f` | The signature is past the expiry its own signer declared, so I won't accept it. |  |
| `e.rule.stale.f` | The signature is outside the age limit this verifier accepts. |  |

## heti itself

Codes beginning `e.self`.

| Code | Message | What to do |
|---|---|---|
| `e.self.config.clock.f` | Nothing was waiting, but these two clocks disagree by too much for that to mean anything. | Nothing here says whose clock is wrong, only that they cannot both be right — so this names a fault rather than a party. Fix whichever host is adrift, usually by letting it sync its time, and ask again; retrying under the same clocks reads the same. The reported gap is the one that must exist, so it is a floor and not an estimate. |
| `e.self.config.store.map-size.f` | The configured store size is not a byte count, so I opened nothing. | Set it to a byte count such as 17179869184 for 16 GiB, or unset it to take that default. |
| `e.self.corrupt.declarations.f` | I can't read my own record of what this lockbox's witnesses have declared, so I stopped. | Delete the file to start the record over. That loses what this lockbox had seen, so any witness that has since stopped declaring will read as though it never did — which is why I am telling you rather than doing it. |
| `e.self.corrupt.sealed-key.f` | I can't read this identifier's sealed next key, so I stopped before rotating it. | Restore the lockbox from a backup taken after this identifier's last rotation, and rotate it from there with the recovery code. |
| `e.self.resource.store.full.f` | A store this process keeps is full, so I could not write to it. | An operator remedy, not a caller's: set HETI_LMDB_MAP_SIZE to a larger byte count and restart the process. LMDB keeps the larger map when the store is reopened, so nothing needs copying, and on Linux the map is address space rather than disk. Retrying against the same map fails the same way. |
| `e.self.unknown.store.f` | A store this process keeps failed in a way I cannot attribute, so I could not use it. | This is a fault on this host rather than anything a caller sent. Check the disk and the store's directory, and keep the store's files before changing anything. |
