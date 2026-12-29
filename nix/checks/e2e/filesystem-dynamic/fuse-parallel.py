"""Open and mutate files through a FUSE mount from more threads than the gates have workers."""

import os
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = sys.argv[1]
THREADS = 16
ROUNDS = 25


def opens(worker):
    """Create, reopen and read distinct files."""
    for step in range(ROUNDS):
        path = f"{ROOT}/open-{worker}-{step}"
        with open(path, "w") as file:
            file.write(path)
        with open(path) as file:
            assert file.read() == path, path


def mutations(worker):
    """Make, rename and remove directories, each worker below its own parent."""
    parent = f"{ROOT}/dir-{worker}"
    os.mkdir(parent)
    for _ in range(ROUNDS):
        os.mkdir(f"{parent}/a")
        os.rename(f"{parent}/a", f"{parent}/b")
        os.rmdir(f"{parent}/b")
    os.rmdir(parent)


for phase in (opens, mutations):
    with ThreadPoolExecutor(THREADS) as pool:
        list(pool.map(phase, range(THREADS)))
    print(f"parallel {phase.__name__} done", flush=True)
