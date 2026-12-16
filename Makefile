PYTHON ?= python

.PHONY: test demo

test:
	$(PYTHON) -m pytest

demo:
	PYTHON=$(PYTHON) bash caller/demo.sh
