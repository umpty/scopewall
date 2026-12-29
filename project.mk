UNCOVERED := src/linux/

.PHONY: lab mutants

lab:
	tests/lab/lab.sh

mutants:
	tests/lab/mutants.py
