
.PHONY: build decontam cards test

build:
	python -c "from etl import owasp; owasp.build()"

decontam:
	python -c "from decontam import check; check.build('build/merged.jsonl', '../evals/tasks', 'build/zero_train.jsonl')"

cards:
	@echo "data cards live in cards/ and are maintained by hand"

test:
	pytest -q
