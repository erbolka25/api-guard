from fastapi import APIRouter

from app.api.v1 import admin, auth, health, notes, users, workspaces

API_V1_PREFIX = "/api/v1"

api_router = APIRouter(prefix=API_V1_PREFIX)
api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(workspaces.router)
api_router.include_router(notes.router)
# Last, and the position carries no meaning for routing - the prefix does. Phase 3c-2: every
# operation under `/api/v1/admin` is gated by `require_platform_admin`, which
# `test_every_admin_route_depends_on_the_platform_admin_guard` enumerates from the published
# schema rather than from this line.
api_router.include_router(admin.router)
