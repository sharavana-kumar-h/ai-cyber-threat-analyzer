from __future__ import annotations

import argparse
import json
from pathlib import Path

from .models import ThreatAnalysisRequest
from .service import ThreatAnalyzerService


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the cybersecurity threat analyzer against a JSON input file.")
    parser.add_argument("--input", required=True, help="Path to a request JSON file.")
    args = parser.parse_args()

    input_path = Path(args.input)
    payload = json.loads(input_path.read_text(encoding="utf-8"))
    request = ThreatAnalysisRequest.model_validate(payload)

    response = ThreatAnalyzerService().analyze(request)
    print(response.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
