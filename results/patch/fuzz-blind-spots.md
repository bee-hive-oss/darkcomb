# GNU patch fuzz blind spots

GNU patch 2.8.1.
Fuzz coverage is not recorded, so every GNU dark spot stays blind.
The GNU dark-spot map and the rank file are read and not rewritten.
Rank numbers are copied from that ranking.
Nothing is filed.

- Dark spots: 2149
- Fuzz hits: not recorded
- Blind spots: 2149
- Corpus: `containers/gnu-patch-seeds/`
- Build totals: 4058 lines, 3363 branches

## Rank 1

```text
r1 src/inp.c scan_input n=29 L:185-186,195,220-222,225,227,230-232,234-235,239 B:181:0 194:0 218:0 225:0|1 230:0|1 231:0|1|2|3 232:0|1|2|3
r1 src/patch.c main n=82 L:180,189,259-260,270-272,274-275,300,334-336,339,341,354,372,389,408,467,470,472,479,481,529-530,593,623,634,644,660,676,697 B:174:0 175:0 184:3 188:0 257:0 268:2 288:3 315:1 332:0 335:0|1 369:1|3 388:0 407:0 461:1 466:0 467:0|1 470:0|1 477:0 491:3 497:0 503:3 505:0 507:1 527:0 544:0 546:1 548:1 555:1|3 556:0|2|3 560:1 580:3 584:1 585:1 586:1 592:1|2 622:0 633:2 643:2 659:0 675:0 696:2
r1 src/patch.c usage n=11 L:883,887,889,894,896-897,900 B:887:0|1 896:0|1
r1 src/patch.c backup_file_name_option n=2 L:908 B:907:0
r1 src/patch.c abort_hunk n=1 L: B:1399:1
r1 src/patch.c check_line_endings n=8 L:1706,1715 B:1705:0 1714:0 1717:0 1718:1|2|3
r1 src/patch.c delete_file_later n=6 L:1774-1776 B:1772:0 1774:0|1
r1 src/patch.c fatal_cleanup n=3 L:1984,1987-1988 B:
r1 src/pch.c grow_patchbuf n=10 L:94,96-100 B:97:0|1 98:0|1
r1 src/pch.c skip_to n=3 L:1132 B:1120:0 1131:0
r1 src/pch.c incomplete_line n=6 L:1999-2001 B:1997:0 1999:0|1
r1 src/pch.c pch_normalize n=21 L:2460-2461,2467-2468 B:2418:2 2442:1|3 2449:1|2 2455:1|2 2461:0|1|2|3 2464:1|2 2468:0|1|2|3
r1 src/safe.c init_dirfd_cache n=5 L:111,116 B:108:1 110:0 122:0
r1 src/safe.c remove_cached_dirfd n=4 L:146,148,150 B:143:0
r1 src/safe.c put_path n=1 L: B:210:1
r1 src/safe.c safe_open n=2 L: B:586:1 587:1
r1 src/safe.c safe_rename n=3 L:602 B:601:0 609:1
r1 src/safe.c safe_mkdir n=2 L:623 B:622:0
r1 src/safe.c safe_rmdir n=3 L:633 B:632:0 636:1
r1 src/safe.c safe_unlink n=2 L:647 B:646:0
r1 src/safe.c safe_chmod n=7 L:663,665-668 B:666:0|1
r1 src/safe.c safe_lchown n=7 L:673,675-678 B:676:0|1
r1 src/safe.c safe_lutimens n=7 L:683,685-688 B:686:0|1
r1 src/safe.c safe_access n=2 L:707 B:706:0
r1 src/util.c lacks_appropriate_privileges n=12 L:189,191-192,195-196,198 B:191:0|1 195:0|1|2|3
r1 src/util.c trystat n=11 L:779,782-787 B:783:0|1 785:0|1
r1 src/util.c ok_to_reverse n=11 L:1130-1131 B:1120:1|5 1128:0 1135:1 1140:0 1145:0 1147:1 1149:1 1151:1
r1 src/util.c fatal_cleanup_and_terminate n=5 L:1175,1177,1181-1183 B:
r1 src/util.c handle_signal n=11 L:1189,1198-1200,1202,1204-1205 B:1198:0|1 1202:0|1
r1 src/util.c undefer_signals n=2 L:1223 B:1222:0
r1 src/util.c init_signals n=2 L: B:1257:1 1258:1
r1 src/util.c replace_slashes n=8 L:1299,1303 B:1287:0 1298:0 1302:0 1307:0|2|3
r1 src/util.c Fclose n=2 L:1647 B:1646:0
r1 src/util.c Fflush n=2 L:1654 B:1653:0
r1 src/util.c Fprintf n=2 L:1665 B:1664:0
r1 src/util.c Fputc n=2 L:1672 B:1671:0
r1 src/util.c Fputs n=2 L:1679 B:1678:0
r1 src/util.c Fseeko n=2 L:1686 B:1685:0
r1 src/util.c Ftello n=2 L:1694 B:1693:0
r1 src/util.c Fwrite n=2 L:1702 B:1701:0
r1 src/version.c version n=3 L:20,22,24 B:
```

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
