# GNU patch fuzz blind spots

GNU patch 2.8.1.
Fuzz coverage is not recorded, so every GNU dark spot stays blind.
The GNU dark-spot map and the rank file are read and not rewritten.
Rank numbers are copied from that ranking.
Nothing is filed.

- Blind spots: 2149
- Corpus: `containers/gnu-patch-seeds/`

## Highest

- `src/inp.c:181 branch 0 rank 1 - untested and never reported`
- `src/inp.c:185 line rank 1 - untested and never reported`
- `src/inp.c:186 line rank 1 - untested and never reported`
- `src/inp.c:194 branch 0 rank 1 - untested and never reported`
- `src/inp.c:195 line rank 1 - untested and never reported`
- `src/inp.c:218 branch 0 rank 1 - untested and never reported`
- `src/inp.c:220 line rank 1 - untested and never reported`
- `src/inp.c:221 line rank 1 - untested and never reported`
- `src/inp.c:222 line rank 1 - untested and never reported`
- `src/inp.c:225 branch 0 rank 1 - untested and never reported`
- `src/inp.c:225 branch 1 rank 1 - untested and never reported`
- `src/inp.c:225 line rank 1 - untested and never reported`

## Draft seed tickets

A person files these. Nothing here was opened.

### src/inp.c:181 branch 0 rank 1

```text
# Seed ticket

## Goal

Add a seed under containers/gnu-patch-seeds/ that reaches src/inp.c:181 branch 0 rank 1 (branch).
Build it on the checked-in GNU patch corpus.

## Stack on

main

## Scope

Allowed files:

- `containers/gnu-patch-seeds/`

## Proof

The new seed is in the corpus and this spot is no longer blind.
Nothing is filed.

## Done when

1. The seed is added under the corpus directory.
```

### src/inp.c:185 line rank 1

```text
# Seed ticket

## Goal

Add a seed under containers/gnu-patch-seeds/ that reaches src/inp.c:185 line rank 1 (line).
Build it on the checked-in GNU patch corpus.

## Stack on

main

## Scope

Allowed files:

- `containers/gnu-patch-seeds/`

## Proof

The new seed is in the corpus and this spot is no longer blind.
Nothing is filed.

## Done when

1. The seed is added under the corpus directory.
```

### src/inp.c:186 line rank 1

```text
# Seed ticket

## Goal

Add a seed under containers/gnu-patch-seeds/ that reaches src/inp.c:186 line rank 1 (line).
Build it on the checked-in GNU patch corpus.

## Stack on

main

## Scope

Allowed files:

- `containers/gnu-patch-seeds/`

## Proof

The new seed is in the corpus and this spot is no longer blind.
Nothing is filed.

## Done when

1. The seed is added under the corpus directory.
```
