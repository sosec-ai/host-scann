.PHONY: install test run clean

install:
	pip install -e .

test:
	pytest tests/ -v

run-serve:
	hostscan serve --host 127.0.0.1 --port 8765

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +
	rm -rf .pytest_cache
	rm -rf build/ dist/ *.egg-info
