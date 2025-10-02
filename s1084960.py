import json
import sys
import urllib.request
from pathlib import Path
from tld import get_fld
from typing import Dict, Any, Tuple, List, Set, Optional, Final
from urllib.parse import urlparse, urljoin

ENTITY_MAP_PATH: Final[str] = "domain_map.json"


class URLParser:
    _suffix_cache = None  # Cache for (normal, wildcard, exception) sets

    @staticmethod
    def get_origin(url: str) -> Tuple[str, str, int]:
        parsed = urlparse(url)
        scheme = parsed.scheme or 'http'
        host = parsed.netloc
        port = parsed.port or (443 if scheme == 'https' else 80)
        return scheme, host, port

    @staticmethod
    def format_origin(scheme: str, host: str, port: int) -> str:
        default_port = (scheme == 'https' and port == 443) or (scheme == 'http' and port == 80)
        if default_port:
            return f"{scheme}://{host}"
        return f"{scheme}://{host}:{port}"

    @staticmethod
    def get_etld_plus_one(url: str) -> Optional[str]:
        return get_fld(url, fix_protocol=True, fail_silently=True)

        # Only until after implementing get_etld_plus_one I saw that we were allowed to use the tld package and that the code should work offline. The code below is the original implementation.

        parsed = urlparse(url)
        hostname = parsed.netloc
        if not hostname:
            return None

        # Fetch and cache the public suffix list on first use
        if URLParser._suffix_cache is None:
            URLParser._suffix_cache = URLParser._fetch_public_suffix_list()

        normal, wildcard, exception = URLParser._suffix_cache
        public_suffix = URLParser._find_public_suffix(hostname, normal, wildcard, exception)

        if not public_suffix:
            return None

        parts = hostname.split('.')
        suffix_parts = public_suffix.split('.')

        if len(parts) <= len(suffix_parts):
            return None  # The domain IS the public suffix (or shorter), can't register this

        num_parts_in_etld_plus_one = len(suffix_parts) + 1
        return '.'.join(parts[-num_parts_in_etld_plus_one:])

    @staticmethod
    def _fetch_public_suffix_list(url: str = "https://publicsuffix.org/list/public_suffix_list.dat") -> Tuple[
        Set[str], Set[str], Set[str]]:
        normal = set()
        wildcard = set()
        exception = set()

        with urllib.request.urlopen(url) as response:
            content = response.read().decode('utf-8')

        for line in content.splitlines():
            line = line.strip()

            if not line or line.startswith('//'):
                continue

            if line.startswith('!'):  # Exception rule: !foo.bar
                exception.add(line[1:])
            elif line.startswith('*.'):  # Wildcard rule: *.foo.bar
                wildcard.add(line[2:])
            else:  # Normal rule: foo.bar
                normal.add(line)

        return normal, wildcard, exception

    @staticmethod
    def _find_public_suffix(domain: str, normal: Set[str], wildcard: Set[str], exception: Set[str]) -> Optional[str]:
        parts = domain.lower().split('.')

        if len(parts) < 1:
            return None

        for i in range(len(parts)):
            suffix = '.'.join(parts[i:])

            if suffix in exception:
                # Exception rule matches
                # The public suffix is the part after the exception
                # e.g, if !city.kawasaki.jp matches, the suffix is kawasaki.jp
                if i + 1 < len(parts):
                    return '.'.join(parts[i + 1:])
                else:  # Edge case: domain is exactly the exception rule
                    return parts[-1]

            if suffix in normal:
                return suffix

            # For wildcard *.example.com, we need to check if "example.com" is in wildcards
            if i + 1 < len(parts):
                parent_suffix = '.'.join(parts[i + 1:])
                if parent_suffix in wildcard:
                    # Wildcard matches, the suffix includes one more label
                    # e.g., *.ck matches foo.ck, bar.ck, etc.
                    return suffix

        # No match found - default to rightmost label (standard TLD)
        return parts[-1] if parts else None


class CookieParser:
    @staticmethod
    def parse_set_cookie_header(cookie_string: str) -> List[Tuple[str, str, Dict[str, str]]]:
        if not cookie_string:
            return []

        cookies = []
        if '=' in cookie_string:
            parts = cookie_string.split(';')
            if parts:
                first_part = parts[0].strip()
                if '=' in first_part:
                    name, value = first_part.split('=', 1)
                    name = name.strip()
                    value = value.strip()

                    attributes = {}
                    for part in parts[1:]:
                        part = part.strip()
                        if '=' in part:
                            attr_name, attr_value = part.split('=', 1)
                            attributes[attr_name.strip().lower()] = attr_value.strip()
                        else:
                            attributes[part.lower()] = 'true'

                    cookies.append((name, value, attributes))

        return cookies

    @staticmethod
    def parse_request_cookie_header(cookie_string: str) -> List[Tuple[str, str]]:
        if not cookie_string:
            return []

        cookies = []
        for cookie_pair in cookie_string.split(';'):
            cookie_pair = cookie_pair.strip()
            if '=' in cookie_pair:
                name, value = cookie_pair.split('=', 1)
                cookies.append((name.strip(), value.strip()))

        return cookies


class EntityMapper:
    def __init__(self):
        self.entity_map: Dict[str, str] = {}
        self._load_entity_map()

    def _load_entity_map(self):
        if not Path(ENTITY_MAP_PATH).exists():
            print(f"Warning: Entity map file not found: {ENTITY_MAP_PATH}")
            return

        with open(ENTITY_MAP_PATH, 'r', encoding='utf-8') as file:
            self.entity_map = json.load(file)

    def get_entity(self, domain: str) -> Optional[Dict[str, Any]]:
        return self.entity_map.get(domain.lower(), None)


class HARAnalyzer:
    def __init__(self, har_path: str):
        self.har_path = har_path
        self.url_parser = URLParser()
        self.entity_mapper = EntityMapper()

        self.num_reqs = 0  # Integer; number of requests.
        self.num_responses = 0  # Integer; number of responses.
        self.num_redirections = 0  # Integer; number of redirections.
        self.num_cross_origin_redirections = 0  # Integer; number of redirections that redirect to a URL with a
        # different eTLD+1 than the original URL (e.g. abc.com -> def.com)
        self.num_requests_w_cookies = 0  # Integer; number of requests with a non-empty Cookie header
        self.num_responses_w_cookies = 0  # Integer; number of responses with a non-empty Set-Cookie header
        self.third_party_domains: List[str] = list()  # List[String]; list of distinct third-party domains (eTLD+1)
        # contacted, excluding requests for which no response is captured.
        self.potential_tracking_cookies: List[Tuple[str, str, str]] = list()  # List[Tuple]; list of distinct (cookie
        # name, cookie value,request_domain) tuples of cookies with attribute SameSite=None. Process request Cookie
        # and Set-Cookie headers to obtain this list (avoid using the already extracted cookies field of the HAR
        # file). Use the registrable domain extracted from the request’s URL; not the cookie’s domain attribute.
        self.third_party_entities: List[str] = list()  # List[String]; list of distinct entity (i.e.
        # company/organization) displayName’s that own the contacted request URL domains (based on DuckDuckGo’s
        # domain -> entity map). Ignore the domains that are not included in the entity map. Use the field.
        self.non_get_request_origins: List[Tuple[str, str, int]] = list()  # List[Tuple]; list of distinct origins to
        # which one or more requests with HTTP methods other than GET (e.g., POST, OPTIONS, ...) were observed. You
        # can assume port number 443 for https connections, and port 80 for http connections.

        self.first_party_etld_plus_one = None
        self.entries = []
        # Track SameSite=None cookies: key = (name, domain), value = True
        self.samesite_none_cookies: Dict[Tuple[str, str], bool] = {}
        # Track all potential tracking cookies found, for deduplication
        self.seen_tracking_cookies: Set[Tuple[str, str, str]] = set()  # Track all p

    def analyze(self) -> Dict[str, Any]:
        self._load_har()

        # Two-pass approach for proper cookie tracking
        # First pass: identify all SameSite=None cookies from Set-Cookie headers
        for entry in self.entries:
            self._first_pass_collect_samesite_none_cookies(entry)

        # Second pass: analyze everything including tracking cookies
        for entry in self.entries:
            self._second_pass_analyze(entry)

        return self.get_results()

    def get_results(self) -> Dict[str, Any]:
        return {
            "num_reqs": self.num_reqs,
            "num_responses": self.num_responses,
            "num_redirections": self.num_redirections,
            "num_cross_origin_redirections": self.num_cross_origin_redirections,
            "num_requests_w_cookies": self.num_requests_w_cookies,
            "num_responses_w_cookies": self.num_responses_w_cookies,
            "third_party_domains": list(self.third_party_domains),
            "potential_tracking_cookies": list(self.potential_tracking_cookies),
            "third_party_entities": list(self.third_party_entities),
            "non_get_request_origins": list(self.non_get_request_origins),
        }

    def _load_har(self):
        with open(self.har_path, 'r', encoding='utf-8') as file:
            har_data = json.load(file)

        self.entries = har_data.get('log', {}).get('entries', [])

        # We assume the first entry's URL is first-party
        if self.entries:
            first_url = self.entries[0].get('request', {}).get('url', '')
            if first_url:
                self.first_party_etld_plus_one = self.url_parser.get_etld_plus_one(first_url)

    def _first_pass_collect_samesite_none_cookies(self, entry: Dict[str, Any]):
        request = entry.get('request', {})
        request_url = request.get('url', '')
        response = entry.get('response', {})
        request_etld_plus_one = self.url_parser.get_etld_plus_one(request_url)

        if not request_etld_plus_one:
            return

        headers = response.get('headers', [])
        for header in headers:
            if header.get('name', '').lower() == 'set-cookie':
                cookie_value = header.get('value', '')
                if cookie_value:
                    parsed_cookies = CookieParser.parse_set_cookie_header(cookie_value)
                    for name, value, attributes in parsed_cookies:
                        if attributes.get('samesite', '').lower() == 'none':
                            self.samesite_none_cookies[(name, request_etld_plus_one)] = True
                            cookie_tuple = (name, value, request_etld_plus_one)
                            if cookie_tuple not in self.seen_tracking_cookies:
                                self.seen_tracking_cookies.add(cookie_tuple)
                                self.potential_tracking_cookies.append(cookie_tuple)

    def _second_pass_analyze(self, entry: Dict[str, Any]):
        request = entry.get('request', {})
        request_url = request.get('url', '')
        request_method = request.get('method', '')
        response = entry.get('response', {})
        status = response.get('status', 0)

        self.num_reqs += 1

        if self._is_valid_response(response):
            self.num_responses += 1
            self._analyze_third_party(request_url)

        self._analyze_redirections(request_url, response, status)
        self._analyze_request_cookies(request, request_url)
        self._analyze_response_cookies(response)
        self._analyze_non_get_origins(request_url, request_method)

    def _analyze_redirections(self, request_url: str, response: Dict[str, Any], status: int):
        if 300 <= status < 400:
            self.num_redirections += 1

            original_etld_plus_one = self.url_parser.get_etld_plus_one(request_url)
            location_header = next((header for header in response.get('headers', [])
                                    if header.get('name', '').lower() == 'location'), None)
            if location_header:
                redirect_url = location_header.get('value', '')
                if not redirect_url.startswith(('http://', 'https://')):  # Handle relative URLs
                    redirect_url = urljoin(request_url, redirect_url)

                redirect_etld_plus_one = self.url_parser.get_etld_plus_one(redirect_url)
                if original_etld_plus_one and redirect_etld_plus_one and original_etld_plus_one != redirect_etld_plus_one:
                    self.num_cross_origin_redirections += 1

    def _analyze_request_cookies(self, request: Dict[str, Any], request_url: str):
        headers = request.get('headers', [])
        has_cookies = False
        request_etld_plus_one = self.url_parser.get_etld_plus_one(request_url)

        if not request_etld_plus_one:
            return

        for header in headers:
            if header.get('name', '').lower() == 'cookie':
                cookie_value = header.get('value', '')
                if cookie_value:
                    has_cookies = True
                    parsed_cookies = CookieParser.parse_request_cookie_header(cookie_value)

                    for name, value in parsed_cookies:
                        if (name, request_etld_plus_one) in self.samesite_none_cookies:
                            cookie_tuple = (name, value, request_etld_plus_one)
                            if cookie_tuple not in self.seen_tracking_cookies:
                                self.seen_tracking_cookies.add(cookie_tuple)
                                self.potential_tracking_cookies.append(cookie_tuple)

        if has_cookies:
            self.num_requests_w_cookies += 1

    def _analyze_response_cookies(self, response: Dict[str, Any]):
        headers = response.get('headers', [])
        has_set_cookie = False

        for header in headers:
            if header.get('name', '').lower() == 'set-cookie':
                cookie_value = header.get('value', '')
                if cookie_value:
                    has_set_cookie = True
                    break

        if has_set_cookie:
            self.num_responses_w_cookies += 1

    def _analyze_third_party(self, request_url: str):
        request_etld_plus_one = self.url_parser.get_etld_plus_one(request_url)
        if not request_etld_plus_one:
            return

        if self.first_party_etld_plus_one and request_etld_plus_one != self.first_party_etld_plus_one:
            if request_etld_plus_one not in self.third_party_domains:
                self.third_party_domains.append(request_etld_plus_one)

                entity = self.entity_mapper.get_entity(request_etld_plus_one)
                if entity:
                    display_name = entity.get('displayName', '')
                    if display_name and display_name not in self.third_party_entities:
                        self.third_party_entities.append(display_name)

    def _analyze_non_get_origins(self, request_url: str, request_method: str):
        if request_method and request_method.upper() != 'GET':
            scheme, host, port = self.url_parser.get_origin(request_url)
            if host:
                origin = (scheme, host, port)
                if origin not in self.non_get_request_origins:
                    self.non_get_request_origins.append(origin)

    @staticmethod
    def _is_valid_response(response: Dict[str, Any]) -> bool:
        status = response.get('status', 0)
        headers = response.get('headers', [])
        content = response.get('content', {})

        return status > 0 or len(headers) > 0 or bool(content.get('size', 0))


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
        print(f"  Third-party domains: {self.results['third_party_domains']}")
        print(f"  Potential tracking cookies: {self.results['potential_tracking_cookies']}")
        print(f"  Third-party entities: {self.results['third_party_entities']}")
        print(f"  Non-GET request origins: {self.results['non_get_request_origins']}")


def combine_results(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    if len(results) < 2:
        return {
            "common_third_party_domains": [],
            "common_third_party_entities": [],
            "common_cookies": []
        }

    third_party_domains_sets = [set(result['third_party_domains']) for result in results]
    third_party_entities_sets = [set(result['third_party_entities']) for result in results]
    cookies_sets = [set(result['potential_tracking_cookies']) for result in results]

    common_domains = set.intersection(*third_party_domains_sets)
    common_entities = set.intersection(*third_party_entities_sets)
    common_cookies = set.intersection(*cookies_sets)

    return {
        "common_third_party_domains": sorted(list(common_domains)),
        "common_third_party_entities": sorted(list(common_entities)),
        "common_cookies": sorted(list(common_cookies))
    }


def main():
    if len(sys.argv) == 1:
        har_files = list(Path('.').glob('*.har'))
    elif len(sys.argv) == 3:
        har_files = [Path(sys.argv[1]), Path(sys.argv[2])]
    else:
        print("Usage: python s1084960.py [HAR_1_PATH HAR_2_PATH]")
        sys.exit(1)

    results = []
    for har_path in har_files:
        analyzer = HARAnalyzer(str(har_path))
        result = analyzer.analyze()
        results.append(result)

        json_path = har_path.with_suffix('.json')
        report_generator = HARReportGenerator(result)
        report_generator.write_json(str(json_path))
        report_generator.print_summary()

    if len(results) >= 2:
        combined = combine_results(results)
        with open('combined.json', 'w', encoding='utf-8') as file:
            json.dump(combined, file, indent=2, ensure_ascii=False)


if __name__ == '__main__':
    main()
