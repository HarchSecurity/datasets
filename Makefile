
.PHONY: build scrub decontam cards test

build:
	python -c "from etl import owasp; owasp.build()"

scrub:
	python -c "from etl import scrub; scrub_corpus('build/merged.jsonl', 'build/merged.scrubbed.jsonl')"

decontam:
	python -c "from decontam import check; check.build('build/merged.scrubbed.jsonl', '../evals/tasks', 'build/zero_train.jsonl')"

cards:
	@echo "data cards live in cards/ and are maintained by hand"

test:
	pytest -q
