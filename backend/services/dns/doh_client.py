from services.common.outcomes import json_object, array_value, object_value, ProviderPayloadError
import requests
import dns.rdata
import dns.rdataclass
import dns.rdatatype

from services.common import provider_http


DOH_URL = "https://dns.google/resolve"


def doh_query(name, record_type):

    result = {
        "name": name,
        "type": record_type,
        "records": [],
        "authenticated": False,
        "response_code": None,
        "error": None
    }

    try:

        response = provider_http.get(
            DOH_URL,
            params={
                "name": name,
                "type": record_type,
                "do": "1",
                "cd": "0"
            },
            headers={
                "Accept": "application/dns-json"
            },
            timeout=(3, 5),
            allow_redirects=False
        )

        if response.status_code != 200:

            result["error"] = (
                f"DoH HTTP {response.status_code}"
            )

            return result

        data = json_object(response)
        if type(data.get("Status")) is not int:
            raise ProviderPayloadError("Invalid DNS response code")

        result["response_code"] = data.get("Status")
        result["authenticated"] = data.get("AD") is True

        if data.get("TC"):

            result["error"] = "Truncated DNS response"

            return result

        if data.get("Status") not in [0, 3]:

            result["error"] = (
                f"DNS response code: {data.get('Status')}"
            )

            return result

        type_number = int(
            dns.rdatatype.from_text(record_type)
        )

        answers = array_value(data.get("Answer", []))
        records = []
        for item in answers:
            object_value(item)
            if type(item.get("type")) is not int or not isinstance(item.get("data"), str):
                raise ProviderPayloadError("Invalid DNS answer")
            if item["type"] == type_number:
                records.append(item["data"])
        result["records"] = records

    except ProviderPayloadError:
        result.update(records=[], authenticated=False, error="Invalid DNS response")

    except requests.Timeout:

        result["error"] = "DNS request timed out"

    except requests.RequestException:

        result["error"] = "DoH connection failed"

    except (ValueError, KeyError):

        result["error"] = "Invalid DNS response"

    return result

def decode_txt(value):

    value = value.strip()

    if not value.startswith('"'):
        return value

    try:

        record = dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.TXT,
            value
        )

        return b"".join(
            record.strings
        ).decode(
            "utf-8",
            errors="replace"
        )

    except Exception:

        return value.strip('"')



def get_txt_records(result):

    return [
        decode_txt(value)
        for value in result["records"]
    ]
