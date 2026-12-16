# Cold-read review

`run` asks two models from different labs to read heti's documentation as a developer who has never heard of heti or KERI, try four tasks using only what the pages say, and report where they got lost, which words they could not define, and which lines of their code they had to guess. `prompt.md` is the reader's brief and `tasks.md` the tasks.

Run it before a release and whenever a guide is added. It needs `codex` and `panel` on the path, and takes ten to thirty minutes. For each finding, record what you changed or why you did not.

A reader that agrees with the documentation proves little, because models trained on the same public material share blind spots, and both will have read about KERI before. The prompt asks them to tag what they understood only from prior knowledge with `[PRIOR]`; those tags, and the places the two readers disagree, are the most useful part of a report.
