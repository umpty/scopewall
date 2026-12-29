UNCOVERED := src/linux/

.PHONY: lab lab-static mutants

lab:
	tests/lab/lab.sh

lab-static:
	tests/lab/lab.sh static

mutants:
	tests/lab/mutants.py
