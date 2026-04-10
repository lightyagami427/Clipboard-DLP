from django.urls import path
from . import views

urlpatterns = [
    path('', views.home_view, name='home'),
    path('api/log', views.log_clipboard, name='log_clipboard'),
    path('api/stats/', views.admin_stats, name='admin_stats'),
    path('analytics/', views.analytics_dashboard, name='analytics'),
    path('policies/', views.policy_list, name='policies'),
    path('policies/create/', views.policy_create, name='policy_create'),
    path('policies/<int:pk>/toggle/', views.policy_toggle, name='policy_toggle'),
    path('policies/<int:pk>/delete/', views.policy_delete, name='policy_delete'),
]