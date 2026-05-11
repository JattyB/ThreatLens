# Contributing to ThreatLens

## Setup
```
git clone https://github.com/JattyB/ThreatLens.git
cd ThreatLens
python -m venv .venv
source .venv/bin/activate   # Linux/Mac
.venv\Scripts\Activate      # Windows
pip install -e ".[dev]"
```

## Running Tests
```
pytest tests/ -v
```

## Adding a New Feed
1. Create a file in `src/threatlens/feeds/`
2. Subclass `ThreatFeed` and implement `fetch()`
3. Register in `src/threatlens/feeds/__init__.py`
4. Add a button in the dashboard template
5. Add a test in `tests/integration/test_feeds.py`

## Code Style
- Type hints on all public functions
- Docstrings explaining design decisions
- Error handling: feeds should never crash, always return FeedResult
