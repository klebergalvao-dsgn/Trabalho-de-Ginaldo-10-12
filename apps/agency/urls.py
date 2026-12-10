from django.urls import path

from apps.agency import views

urlpatterns = [
    path("agency", views.AgencyView.as_view(), name="agency"),
    path("dashboard", views.DashboardView.as_view(), name="dashboard"),
    path("members", views.MemberListView.as_view(), name="members"),
    path("members/<uuid:user_id>", views.MemberDetailView.as_view(), name="member-detail"),
    path("invitations", views.InvitationListView.as_view(), name="invitations"),
    path("invitations/accept", views.InvitationAcceptView.as_view(), name="invitation-accept"),
    path("invitations/<uuid:invitation_id>", views.InvitationDetailView.as_view(), name="invitation-detail"),
]
