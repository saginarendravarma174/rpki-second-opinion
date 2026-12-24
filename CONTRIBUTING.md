# Contributing

Thanks for looking. This is a small personal project, and the code is meant to stay small enough to read in an afternoon: about 2,700 lines of Java in one package.

## Before you write code

- **A bug or an idea**: open an issue first. A small tree that shows the problem is the most useful bug report.
- **A new damage case** is the most useful contribution. See below.
- **A new dependency** needs a strong reason. The checker loads only the JDK and Bouncy Castle, so that the second opinion stays independent of every other RPKI code base.
- **Code from another checker** is not accepted, for the same reason. Rules are written from the RFCs and the draft, with the section in a comment.

## Running it

You need Java 21 and Maven.

```bash
mvn package      # builds target/second-opinion-0.1.0.jar and runs the tests
./so             # prints the commands
```

To compare with the lab's checkers you also need a built checkout of [pqc-rpki-lab](https://github.com/marokiki/pqc-rpki-lab). Notes on building it are in [docs/DESIGN.md](docs/DESIGN.md#running-the-labs-checkers).

## Adding a damage case

1. Add a fault flag in `Make.java` or `Forge.java` that produces the damaged file. The file should stay consistent in every other respect: recompute digests, re-sign, update the manifest. A case that fails for two reasons tests neither.
2. Add one line to the list in `Damage.java`: the name, the target, the flag, what a correct checker outputs, and a plain sentence that says what is wrong.
3. Run `mvn test`. `DamageTest` picks the case up and fails unless the checker's output matches the answer sheet and the report names a finding.
4. If the lab's checkers are built, run `tools/compare.sh` on the new case and add the row to `results/damage-cases.csv`.

## What a change needs

- A test that fails without it.
- Plain comments that say why, and which section of which document the rule comes from.
- No change to what a clean tree outputs: `RoundTripTest` must still pass for every suite.

## Licence

By contributing you agree that your contribution is released under the [MIT licence](LICENSE).
