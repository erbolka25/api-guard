"""Request and response schemas.

Separate models per direction on purpose: an input schema and an output schema for the same
entity have different security requirements, and one shared model inevitably leaks a field in
one direction to satisfy the other (OWASP API3).
"""
