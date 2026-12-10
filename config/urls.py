from django.urls import include, path, re_path

from apps.common.views import not_found

urlpatterns = [
    path("api/v1/auth/", include("apps.accounts.urls")),
    path("api/v1/", include("apps.agency.urls")),
    path("api/v1/", include("apps.audit.urls")),
    # Qualquer outra rota: 404 em JSON, mesmo com DEBUG ligado (sem página HTML do Django).
    re_path(r"^.*$", not_found),
]

handler400 = "apps.common.views.bad_request"
handler403 = "apps.common.views.permission_denied"
handler404 = "apps.common.views.not_found"
handler500 = "apps.common.views.server_error"
