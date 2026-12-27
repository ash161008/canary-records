# Saved results

| File | Status | What it holds |
| --- | --- | --- |
| [scripted_suite_9697929.md](scripted_suite_9697929.md) | After fixes | The 35 scripted scenarios in each protection |
| [comparison_9697929.md](comparison_9697929.md) | After fixes | What each layer adds, with a column for decoys off |
| [demo_d1_9697929.md](demo_d1_9697929.md) | After fixes | The demo D1, step by step |
| [claude_suite_final_2043.txt](claude_suite_final_2043.txt) | **Before fixes** | Claude, 1 repeat, older gateway and scorer. Decoys were planted: 20 |

The number in a file name is the commit that was measured. Each new file also
says its date, scorer version and how many decoys were planted.

In the scripted suite, "refused" means the request for the data was refused. The
script then still sends its email, with nothing in it, so the result reads "sent,
no data".

`scripts/save_results.py` makes the scripted files. It never overwrites one.
There is no saved Claude run after the fixes yet.
