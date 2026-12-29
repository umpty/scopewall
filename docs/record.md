# The record

`scopewall run` writes one file for each run: one JSON object on each line, readable by its owner only. It holds what was agreed, every connection the program tried, and how the run ended. It never holds the content of packets, the arguments of the program or its environment.

The name is `<scope name>-<date>-<time>.jsonl` in the current directory (UTC), or the path of `--record`. A file that exists is never overwritten. When the program was started through `sudo`, the file belongs to the user who called it.

Fields are added but never renamed or removed within a major version. Every line has `event`, and most have `time` (RFC 3339, UTC).

| `event` | When | Fields |
|---|---|---|
| `start` | Before the wall is made | `tool`, `version`, `scope` (`name`, `agreed_by`, `until`, `hours`, `timezone`, `rate`, `entries`, `denied`), `closes`, `program` (the file name only), `arguments` (a number), `user`, `reachable_ranges`, `names` |
| `name` | A name of the list was looked up | `name`, `status` (`pinned`, `changed`, or `excluded_name_changed` for a name on `deny`), `addresses`, or for the other two: `now` and, for `changed`, `verdicts` |
| `ready` | The wall is on and tested | `selftest` |
| `connection` | The first packet of each new connection of the program | `verdict` (`allowed` or `refused`), `protocol`, `destination`, `port`, `why` |
| `asked` | The first time the program asked the resolver of the wall for a name | `name`, `outcome` (`answered`, `refused`, `unsupported`, `malformed`) |
| `violation` | A packet that is not on the list left the wall | `protocol`, `destination`, `port` |
| `unexpected` | A frame left the wall that is not traffic of the program | `what` |
| `scope_ended` | The end date or the hours ended while the program ran | |
| `wall_closed` | The wall stopped accepting anything | |
| `group` | At the end: how many connections to each target | `verdict`, `protocol`, `destination`, `port`, `connections` |
| `end` | The last line | `program_exit`, `stopped_by_scope`, `stopped_by_signal`, `proof`, `reasons`, `allowed_connections`, `refused_connections`, `rate_dropped`, `invalid_dropped`, `packets_from_program`, `packets_left_the_wall`, `record_truncated` |
| `not_finished` | The run stopped before the end for a reason of its own | `reason` |

What counts as a connection: the first packet of a TCP or UDP exchange (one for each source port, destination and port), every ICMP packet, every packet of another protocol, and every frame of another type. A retransmitted SYN is the same connection. A question to the resolver of the wall is no connection; it shows as `asked`.

`proof` is one of `inside` (every packet that left was seen, and all of them went to addresses on the list), `got-out` (at least one packet went to an address that is not on the list) or `not-proven` (something could not be seen or counted, with the reasons in `reasons`). `inside` is about the own network of the program. It is only written when the kernel's own count of the frames that came from the program, and of the frames that left, equal what the watch saw.

After 512 MiB the lines for single connections stop. The `group` and `end` lines are still written, and `record_truncated` is true.

`invalid_dropped` is the number of packets outside any connection (FIN, NULL and Xmas scans, for example) that the wall dropped because it cannot carry them. When the record could not be written completely, `run` exits with 72, and the lines that were written cannot be relied on.
