"""Local management commands.

Not importable by the application: nothing in ``app/`` imports from here, and nothing here is
reachable over HTTP. These are operator tools, run deliberately from a shell or a scheduler,
and that separation is the point - a management action that could be triggered by a request
would be an endpoint, with all the authorization questions an endpoint brings.
"""
