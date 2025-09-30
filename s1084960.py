import json
import sys
from pathlib import Path
from typing import Dict, Any


def analyze_har(har_path: str) -> Dict[str, Any]:
    with open(har_path, 'r', encoding='utf-8') as file:
        har_data = json.load(file)

    entries = har_data.get('log', {}).get('entries', [])

    num_reqs = 0
    num_responses = 0
    num_redirections = 0
    num_cross_origin_redirections = 0
    num_requests_w_cookies = 0
    num_responses_w_cookies = 0
    third_party_domains = set()
    potential_tracking_cookies = set()
    third_party_entities = set()
    non_get_request_origins = set()

    results = {
        "num_reqs": num_reqs,
        "num_responses": num_responses,
        "num_redirections": num_redirections,
        "num_cross_origin_redirections": num_cross_origin_redirections,
        "num_requests_w_cookies": num_requests_w_cookies,
        "num_responses_w_cookies": num_responses_w_cookies,
        "third_party_domains": sorted(list(third_party_domains)),
        "potential_tracking_cookies": sorted(list(potential_tracking_cookies)),
        "third_party_entities": sorted(list(third_party_entities)),
        "non_get_request_origins": sorted(list(non_get_request_origins)),
    }

    return results


def main():
    if len(sys.argv) != 2:
        print("Usage: python s1084960.py <har_file>")
        sys.exit(1)

    har_path = sys.argv[1]

    if not Path(har_path).exists():
        print(f"Error: HAR file not found: {har_path}")
        sys.exit(1)

    results = analyze_har(har_path)
    har_file = Path(har_path)
    json_path = har_file.with_suffix('.json')
    with open(json_path, 'w', encoding='utf-8') as file:
        json.dump(results, file, indent=2, ensure_ascii=False)

    print(f"Results written to {json_path}")
    print(f"\nSummary:")
    print(f"  Requests: {results['num_reqs']}")
    print(f"  Responses: {results['num_responses']}")
    print(f"  Redirections: {results['num_redirections']}")
    print(f"  Cross-origin redirections: {results['num_cross_origin_redirections']}")
    print(f"  Requests with cookies: {results['num_requests_w_cookies']}")
    print(f"  Responses with cookies: {results['num_responses_w_cookies']}")
    print(f"  Third-party domains: {len(results['third_party_domains'])}")
    print(f"  Potential tracking cookies: {len(results['potential_tracking_cookies'])}")
    print(f"  Third-party entities: {len(results['third_party_entities'])}")
    print(f"  Non-GET request origins: {len(results['non_get_request_origins'])}")


if __name__ == '__main__':
    main()
