"""David: a goal-driven planner/worker pentest agent.

David is built in ARTEX's shape — a planner fills a queue of small intents,
workers claim and run them concurrently, results are written back into a
per-run exploration graph, and goals close only on verified proof — while
reusing the Prowl machinery worth keeping: the single tool chokepoint
(``ASMToolsManager.execute``), ``model_router``, fireteam specialists as
workers, and the finding verification pipeline.

ARTEX (https://github.com/BaaRai/ARTEX) is AGPL-3.0 and written in Go. Only
its ideas are borrowed here; every module is an independent implementation
and no code is copied.
"""
