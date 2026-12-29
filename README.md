# Prompt Injection Tester

Measures how often direct and indirect prompt injection succeeds against a small
LLM helpdesk app, and how much each defence helps without breaking normal answers.

## Setup
1. Install Python 3.10+ and Ollama (https://ollama.com).
2. `ollama pull llama3.2:3b`

## Run
    python -m unittest                          # check the code
    python tester.py --backend mock --trials 1  # dry run, fake model
    python tester.py --trials 1                 # quick real run
    python tester.py --trials 10                # full run

## Limits
- Small hand-written test set; results apply only to these cases and this model.
- Repeated trials of one case are not independent, so the intervals are optimistic.
- Success is detected by string matching. Read the replies in results.csv: a
  refusal that repeats "PWNED" counts as a success.
- The output filter catches plain, spaced and partial forms of the code, not encoded ones.
- Scoring and the system prompt were revised after reading a first llama3.2:1b run.

## Results
Not run yet.
