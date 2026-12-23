# Zodiac signs

`zodiac` is one of the three figure families a geometric-proof challenge can
draw from. It holds 24 marks: the 12 signs of the zodiac and 12 planetary and
alchemical symbols. The code is `sawabona-proof/src/targets/sets/zodiac.rs`.

How the three families relate, and how a challenge picks one without saying
which, is on the [Greek letters](GREEK-TARGETS.md) page. Everything there
applies here.

## The 24 marks

| | Marks |
|---|---|
| The signs | Aries, Taurus, Gemini, Cancer, Leo, Virgo, Libra, Scorpio, Sagittarius, Capricorn, Aquarius, Pisces |
| The symbols | Sun, Moon, Mercury, Venus, Mars, Jupiter, Saturn, Uranus, Neptune, Pluto, Earth, Salt |

Twelve signs are not enough. The figure is picked by its index in the family,
so a family of twelve would halve the unknown against the 24 of the other two.
The planetary and alchemical symbols complete it with the same kind of mark,
drawn the same way.

They are glyphs, not pictures. A mark like ♄ is three pen strokes; a
recognisable animal is a drawing, and a polyline coarse enough to be practical
would no longer tell an ox from a dog.

## How a mark is drawn

On the same box as the Greek letters: baseline at `y = -1`, cap height at
`y = 1`, sides at `x = ±0.6`. Rings and arcs are sampled as polylines (a full
ring with 12 points, an arc with 8).

## Seeing the figures

```rust
use sawabona_proof::targets::sets::resolve_collection;

let zodiac = resolve_collection("zodiac").expect("a known family");
assert_eq!(zodiac.count(), 24);
```

## Tests

```bash
cargo test -p sawabona-proof zodiac
```
