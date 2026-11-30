"""Service layer: business rules and authorization decisions.

Routes parse and shape HTTP; services decide what may happen. Keeping the decision here (and
not in the route) is what makes the Phase 3 permission matrix enforceable in one place.
"""
