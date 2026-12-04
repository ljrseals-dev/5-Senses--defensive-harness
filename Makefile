# EXPERIMENTAL. Thin wrappers over run_harness.sh. TARGET=/path/to/5-Senses
TARGET ?= $(HOME)/5-Senses
.PHONY: detections v2 families apply test lab lab-logs
detections: ; ./run_harness.sh detections
v2:         ; ./run_harness.sh v2
families:   ; ./run_harness.sh families
apply:      ; ./run_harness.sh apply-5senses $(TARGET)
test:       ; ./run_harness.sh test-5senses $(TARGET)
lab:        ; ./run_harness.sh lab-offline $(TARGET)
lab-logs:   ; ./run_harness.sh lab-offline-logs $(TARGET)
