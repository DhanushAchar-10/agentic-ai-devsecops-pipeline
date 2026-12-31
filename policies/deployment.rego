package supplychain.deployment

import rego.v1

default allow := false

deny contains "image signature is not verified" if {
  object.get(object.get(input, "signature", {}), "verified", false) != true
}

deny contains "build provenance is not verified" if {
  object.get(object.get(input, "provenance", {}), "verified", false) != true
}

deny contains "image digest is missing or invalid" if {
  digest := object.get(object.get(input, "image", {}), "digest", "")
  not regex.match("^sha256:[a-f0-9]{64}$", digest)
}

deny contains "high severity vulnerabilities must be zero" if {
  object.get(object.get(input, "vulnerabilities", {}), "high", -1) != 0
}

deny contains "critical severity vulnerabilities must be zero" if {
  object.get(object.get(input, "vulnerabilities", {}), "critical", -1) != 0
}

allow if {
  count(deny) == 0
}

test_all_checks_pass if {
  allow with input as {
    "image": {"digest": sprintf("sha256:%064d", [1])},
    "signature": {"verified": true},
    "provenance": {"verified": true},
    "vulnerabilities": {"high": 0, "critical": 0}
  }
}

test_unsigned_image_is_denied if {
  not allow with input as {
    "image": {"digest": sprintf("sha256:%064d", [1])},
    "signature": {"verified": false},
    "provenance": {"verified": true},
    "vulnerabilities": {"high": 0, "critical": 0}
  }
}

test_unverified_provenance_is_denied if {
  not allow with input as {
    "image": {"digest": sprintf("sha256:%064d", [1])},
    "signature": {"verified": true},
    "provenance": {"verified": false},
    "vulnerabilities": {"high": 0, "critical": 0}
  }
}

test_high_vulnerability_is_denied if {
  not allow with input as {
    "image": {"digest": sprintf("sha256:%064d", [1])},
    "signature": {"verified": true},
    "provenance": {"verified": true},
    "vulnerabilities": {"high": 1, "critical": 0}
  }
}

test_missing_vulnerability_counts_are_denied if {
  not allow with input as {
    "image": {"digest": sprintf("sha256:%064d", [1])},
    "signature": {"verified": true},
    "provenance": {"verified": true},
    "vulnerabilities": {}
  }
}

test_synthetic_untrusted_dependency_is_denied if {
  not allow with input as {
    "image": {"digest": sprintf("sha256:%064d", [1])},
    "signature": {"verified": false},
    "provenance": {"verified": false},
    "vulnerabilities": {"high": 0, "critical": 0},
    "dependency": {"source": "untrusted-fixture", "trusted": false}
  }
}
