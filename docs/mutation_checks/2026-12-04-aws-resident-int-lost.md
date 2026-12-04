# FLK1b: why aws_resident_test once saw "INT: the client ended with status 0, not 130"

The failure was seen once, on 2026-12-04, before #147.
At that time the INT case signalled the call as soon as the server had a handler for it, not once the call was held at the fake.

## Hypotheses, and what decided each one

A harness started the fake and the resident server as lib.sh does.
It sent INT to the client at a swept delay d after the handler appeared, recorded whether the call was already held at the fake (GET /_fake/gather), and counted the client as lost if it was still alive 4 s after the signal.

- H1, the call finished before the INT arrived, so the barrier was not enough: ruled out.
  Every lost INT happened with the call not yet at the fake (held 0).
  The call reached the fake after the signal, and it ended only when the gather's 20 s timeout let the GET answer 200.
- H2, the client mapped a child killed by a signal to 0: ruled out.
  The child itself exited 0: an instrumented aws_resident.py logged "exit rc=0", and the client reported that faithfully.
- H3, the INT reached the child in a disposition other than its handler: ruled out.
  The instrumented Python handler ran, and it logged its stack.
- The cause: the handler ran, and raised KeyboardInterrupt, while botocore was parsing endpoints.json (loaders.load_file, json scan_once).
  No Python except ever handled that KeyboardInterrupt: sys.monitoring EXCEPTION_HANDLED saw none, though in an ordinary INT case it sees 25.
  So the exception was dropped in C, and the CLI went on to make the call.

## Measurements (Alex's Mac, CPython 3.15.2, awscli 2.37.13)

- Resident, the call not yet at the fake: 2 lost in 505 trials, plus 1 more with monitoring on.
- Resident, the call held at the fake: 0 lost in 316 trials.
- A fresh aws, with no resident server at all, d from 150 to 300 ms (it reaches the fake at about 200 to 300 ms): 1 lost in 111 trials, with the same signature.
  So the loss is the CLI's and its interpreter's, and the resident reproduces a fresh aws faithfully.
- Not reproduced in a minimal loop: json.loads of endpoints.json with SIGALRM, botocore's loader with SIGINT from another process, and the same with the full CLI imported (0 lost in 1300).
  So the trigger needs the CLI's own run, and the exact CPython path is not pinned down.

## The fix

#147's barrier is the fix: the INT case signals only once the call is held at the fake, where an INT always ends the call (0 lost in 316).
This change only writes the reason beside the barrier in tools/cbase.d/test/aws_resident_test.sh.
A mutant without the barrier is not deterministic: it loses about 1 INT in 250 when the signal lands during startup.
