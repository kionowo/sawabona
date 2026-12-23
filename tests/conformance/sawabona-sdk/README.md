# SDK conformance vectors

`vectors.json` is the one file every Sawabona SDK runs its conformance suite
against: the advertised proof version reaches the proof, an entitlement bound
to another licence key is refused before the cache is consulted, and the
engine's refusal code reaches the public error.

Each SDK reads it from here — the `sawabona` repository checked out beside the
SDK's own — or from the path in `SAWABONA_VECTORS`. It is read, never copied:
a copy keeps passing after the contract moves.

The file is generated; do not edit it by hand. A change to it is a change to
the contract all nine SDKs are held to.
