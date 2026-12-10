import argparse
import json
import os
from glob import glob


ACCEPTED_REQUIREMENTS_FILENAMES = ['requirements.txt']
SITES = [
    'vu.nl', 'uva.nl', 'universiteitleiden.nl',
    'tilburguniversity.edu', 'tue.nl', 'ru.nl'
    ]


def check_missing_files(student_number):
    subm_files = os.listdir()

    found_requirements = False
    found_domain_map = False
    found_src_code_file = False
    found_combined = False

    n_har_count = 0
    n_json_count = 0

    for subm_file in subm_files:
        if subm_file in ACCEPTED_REQUIREMENTS_FILENAMES:
            found_requirements = True
        elif subm_file == 'domain_map.json':
            found_domain_map = True
        elif subm_file == (student_number + ".py"):
            found_src_code_file = True
        elif subm_file == 'combined.json':
            found_combined = True

        elif subm_file.endswith(".har") and subm_file[:-4] in SITES:
            n_har_count += 1
        elif subm_file.endswith(".json") and subm_file[:-5] in SITES:
            n_json_count += 1

    if not found_requirements:
        print('🚨 requirements.txt is missing')
    if not found_domain_map:
        print('🚨 domain_map.json is missing')
    if not found_src_code_file:
        print('☢️ No source code file found')

    if not found_combined:
        print('🚨 combined.json is missing')
    if n_har_count != 2:
        print(f'🚨 Found {n_har_count} har files; should have been 2.')
    if n_json_count < 2:
        print(f'🚨 Found {n_json_count} json files; should have been 2.')

    if (found_requirements and found_domain_map and
        found_src_code_file and found_combined and
        n_har_count == 2 and n_json_count == 2):
        print('✅ All files found')
    else:
        print('❌ Not all files found')
        print("Files:", subm_files)


def check_variable_name_and_type(
        student_solutions, variable_name, json_file, instance):
    if variable_name not in student_solutions:
        print(f'🚨 Variable {variable_name} not found in {json_file}')
        return False
    if not isinstance(student_solutions[variable_name], instance):
        print(f'🚨 Variable {variable_name} in {json_file} is not a {instance}\
               but a {type(student_solutions[variable_name]).__name__}')
        return False
    return True


def check_answer_format_sites():
    # subm_files = os.listdir()

    har_files = glob("*.har")

    for har_file in har_files:
        if har_file[:-4] not in SITES:
            print(f'🚨 HAR file {har_file} has incorrect name')
            continue

        json_file = har_file[:-4] + ".json"
        if not os.path.exists(json_file):
            print(f'🚨 Missing corresponding JSON file for {har_file}')
            continue

        with open(json_file, 'r', encoding='utf-8') as f:
            student_solutions = json.load(f)

        json_file_is_ok = True

        for variable in [
            'num_reqs', 'num_responses', 'num_redirections',
            'num_cross_origin_redirections', 'num_requests_w_cookies',
            'num_responses_w_cookies']:
            if not check_variable_name_and_type(
                student_solutions, variable, json_file, int):
                json_file_is_ok = False

        if not check_variable_name_and_type(
            student_solutions, 'third_party_domains', json_file, list):
            json_file_is_ok = False
        else:
            for item in student_solutions['third_party_domains']:
                if not isinstance(item, str) and item is not None:
                    print(f'🚨 Item {item} in third_party_domains \
                          in {json_file} is not a string but a \
                            {type(item).__name__}')
                    json_file_is_ok = False
                    break

        if not check_variable_name_and_type(
            student_solutions, 'potential_tracking_cookies', json_file, list):
            json_file_is_ok = False
        else:
            for item in student_solutions['potential_tracking_cookies']:
                if not isinstance(item, tuple) and not isinstance(item, list):
                    print(f'🚨 Item {item} in potential_tracking_cookies in \
                          {json_file} is not a tuple but a {type(item).__name__}')
                    json_file_is_ok = False
                    break
                if len(item) != 3:
                    print(f'🚨 Item {item} in potential_tracking_cookies in {json_file} \
                          is not of length 3 (cookie name, cookie value, request_domain)')
                    json_file_is_ok = False
                    break


        if not check_variable_name_and_type(
            student_solutions, 'third_party_entities', json_file, list):
            json_file_is_ok = False
        else:
            for item in student_solutions['third_party_entities']:
                if not isinstance(item, str) and item is not None:
                    print(f'🚨 Item {item} in third_party_entities in \
                          {json_file} is not a string but a {type(item).__name__}')
                    json_file_is_ok = False
                    break

        if not check_variable_name_and_type(
            student_solutions, 'non_get_request_origins', json_file, list):
            json_file_is_ok = False
        else:
            for item in student_solutions['non_get_request_origins']:
                # should be tuples, but we also except lists
                if not isinstance(item, tuple) and not isinstance(item, list):
                    print(f'🚨 Item {item} in non_get_request_origins in \
                          {json_file} is not a tuple but a {type(item).__name__}')
                    json_file_is_ok = False
                    break

        if json_file_is_ok:
            print(f'✅ {json_file} is correctly formatted')
        else:
            print(f'❌ {json_file} is incorrectly formatted')


def check_answer_format_combined():
    if not os.path.exists('combined.json'):
        print('🚨 Missing combined.json JSON file')
        return

    with open('combined.json', 'r', encoding='utf-8') as f:
        student_solutions = json.load(f)

    combined_file_is_ok = True

    if not check_variable_name_and_type(
        student_solutions, 'common_third_party_domains', 'combined.json', list):
        combined_file_is_ok = False
    else:
        for item in student_solutions['common_third_party_domains']:
            if not isinstance(item, str) and item is not None:
                print(f'🚨 Item {item} in combined_third_party_domains \
                      in combined.json is not a string but a \
                      {type(item).__name__}')
                combined_file_is_ok = False
                break

    if not check_variable_name_and_type(
        student_solutions, 'common_third_party_entities', 'combined.json', list):
        combined_file_is_ok = False
    else:
        for item in student_solutions['common_third_party_entities']:
            if not isinstance(item, str) and item is not None:
                print(f'🚨 Item {item} in common_third_party_entities in combined.json is not a string but a {type(item).__name__}')
                combined_file_is_ok = False
                break

    if not check_variable_name_and_type(
        student_solutions, 'common_cookies', 'combined.json', list):
        combined_file_is_ok = False
    else:
        for item in student_solutions['common_cookies']:
            if not isinstance(item, tuple) and not isinstance(item, list):
                print(f'🚨 Item {item} in common_cookies in combined.json \
                      is not a tuple but a {type(item).__name__}')
                combined_file_is_ok = False
                break
            if len(item) != 3:
                print(f'🚨 Item {item} in common_cookies in \
                      combined.json is not of length 3 (cookie name,\
                       cookie value, request_domain)')
                combined_file_is_ok = False
                break

    if combined_file_is_ok:
        print('✅ combined.json is correctly formatted')
    else:
        print('❌ combined.json is incorrectly formatted')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Check submission files")
    parser.add_argument("student_number", help="Student number, e.g. s012345")
    args = parser.parse_args()

    check_missing_files(args.student_number)
    check_answer_format_sites()
    check_answer_format_combined()
