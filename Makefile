# EXPERIMENTAL. Thin wrappers over run_harness.sh. TARGET=/path/to/5-Senses
TARGET ?= $(HOME)/5-Senses
.PHONY: detections apply test lab lab-logs
detections: ; ./run_harness.sh detections
apply:      ; ./run_harness.sh apply-5senses $(TARGET)
test:       ; ./run_harness.sh test-5senses $(TARGET)
lab:        ; ./run_harness.sh lab-offline $(TARGET)
lab-logs:   ; ./run_harness.sh lab-offline-logs $(TARGET)
