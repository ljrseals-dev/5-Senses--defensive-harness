# EXPERIMENTAL. Thin wrappers over run_harness.sh.  TARGET=/path/to/5-Senses
TARGET ?= $(HOME)/5-Senses
.PHONY: secure-llm secure-llm-tests help detections v2 families test-all apply test lab lab-logs
help:       ; @./run_harness.sh help
secure-llm: ; ./run_harness.sh secure-llm
secure-llm-tests: ; ./run_harness.sh secure-llm-tests
detections: ; ./run_harness.sh v2
v2:         ; ./run_harness.sh v2
families:   ; ./run_harness.sh families
test-all:   v2
apply:      ; ./run_harness.sh apply-5senses $(TARGET)
test:       ; ./run_harness.sh test-5senses $(TARGET)
lab:        ; ./run_harness.sh lab-offline $(TARGET)
lab-logs:   ; ./run_harness.sh lab-offline-logs $(TARGET)
