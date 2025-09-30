import json
import sys
from pathlib import Path
from typing import Dict, Any, Set, Tuple

class HARAnalyzer:
    def __init__(self, har_path: str):
        self.har_path = har_path

        self.num_reqs = 0
        self.num_responses = 0
        self.num_redirections = 0
        self.num_cross_origin_redirections = 0
        self.num_requests_w_cookies = 0
        self.num_responses_w_cookies = 0
        self.third_party_domains: Set[str] = set()
        self.potential_tracking_cookies: Set[Tuple[str, str, str]] = set()
        self.third_party_entities: Set[str] = set()
        self.non_get_request_origins: Set[str] = set()

        self.entries = []

    def load_har(self):
        with open(self.har_path, 'r', encoding='utf-8') as file:
            har_data = json.load(file)

        self.entries = har_data.get('log', {}).get('entries', [])

    def analyze_entry(self, entry: Dict[str, Any]):
        request = entry.get('request', {})
        request_url = request.get('url', '')
        request_method = request.get('method', '')
        self.num_reqs += 1

        response = entry.get('response', {})
        status = response.get('status', 0)

        if status > 0:
            self.num_responses += 1

        if 300 <= status < 400:  # Redirection status codes
            self.num_redirections += 1

    def analyze(self) -> Dict[str, Any]:
        self.load_har()

        for entry in self.entries:
            self.analyze_entry(entry)

        return self.get_results()

    def get_results(self) -> Dict[str, Any]:
        return {
            "num_reqs": self.num_reqs,
            "num_responses": self.num_responses,
            "num_redirections": self.num_redirections,
            "num_cross_origin_redirections": self.num_cross_origin_redirections,
            "num_requests_w_cookies": self.num_requests_w_cookies,
            "num_responses_w_cookies": self.num_responses_w_cookies,
            "third_party_domains": sorted(list(self.third_party_domains)),
            "potential_tracking_cookies": sorted(list(self.potential_tracking_cookies)),
            "third_party_entities": sorted(list(self.third_party_entities)),
            "non_get_request_origins": sorted(list(self.non_get_request_origins)),
        }


class HARReportGenerator:
    def __init__(self, results: Dict[str, Any]):
        self.results = results

    def write_json(self, output_path: str):
        with open(output_path, 'w', encoding='utf-8') as file:
            json.dump(self.results, file, indent=2, ensure_ascii=False)

    def print_summary(self):
        print(f"\nSummary:")
        print(f"  Requests: {self.results['num_reqs']}")
        print(f"  Responses: {self.results['num_responses']}")
        print(f"  Redirections: {self.results['num_redirections']}")
        print(f"  Cross-origin redirections: {self.results['num_cross_origin_redirections']}")
        print(f"  Requests with cookies: {self.results['num_requests_w_cookies']}")
        print(f"  Responses with cookies: {self.results['num_responses_w_cookies']}")
        print(f"  Third-party domains: {len(self.results['third_party_domains'])}")
        print(f"  Potential tracking cookies: {len(self.results['potential_tracking_cookies'])}")
        print(f"  Third-party entities: {len(self.results['third_party_entities'])}")
        print(f"  Non-GET request origins: {len(self.results['non_get_request_origins'])}")


def main():
    if len(sys.argv) != 2:
        print("Usage: python s1084960.py <har_file>")
        sys.exit(1)

    har_path = sys.argv[1]

    if not Path(har_path).exists():
        print(f"Error: HAR file not found: {har_path}")
        sys.exit(1)

    analyzer = HARAnalyzer(har_path)
    results = analyzer.analyze()

    har_file = Path(har_path)
    json_path = str(har_file.with_suffix('.json'))

    report_generator = HARReportGenerator(results)
    report_generator.write_json(json_path)
    report_generator.print_summary()


if __name__ == '__main__':
    main()
