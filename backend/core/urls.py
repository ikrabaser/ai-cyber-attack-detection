from django.urls import path

from . import views, views_centrifugo, views_panel

urlpatterns = [
    path("healthz/", views.healthz),
    path("panel/", views_panel.panel),
    path("panel/api/snapshot/", views_panel.snapshot),
    path("panel/api/stats/", views_panel.stats_view),
    path("panel/api/ml/", views_panel.ml_report_view),
    path("panel/api/events/", views_panel.events_view),
    path("panel/api/source/", views_panel.source_view),
    path("panel/api/incident/", views_panel.incident_view),
    path("panel/api/copilot/", views_panel.copilot_view),
    path("panel/api/topology/", views_panel.topology_view),
    path("panel/api/topology/devices/", views_panel.devices_view),
    path("panel/api/topology/devices/<int:device_id>/", views_panel.device_detail_view),
    path("panel/api/topology/devices/<int:device_id>/services/", views_panel.device_services_view),
    path(
        "panel/api/topology/devices/<int:device_id>/services/<int:service_id>/",
        views_panel.device_service_detail_view,
    ),
    path("panel/api/topology/dependencies/", views_panel.dependencies_view),
    path("panel/api/topology/dependencies/<int:dependency_id>/", views_panel.dependency_detail_view),
    path("panel/api/topology/firewall-rules/", views_panel.firewall_rules_view),
    path("panel/api/topology/firewall-rules/<int:rule_id>/", views_panel.firewall_rule_detail_view),
    path("panel/api/whatif/", views_panel.whatif_view),
    path("panel/api/whatif/stats/", views_panel.whatif_stats_view),
    path("panel/api/whatif/save/", views_panel.whatif_save_view),
    path("panel/api/whatif/history/", views_panel.whatif_history_view),
    path("panel/api/whatif/history/<int:run_id>/", views_panel.whatif_history_detail_view),
    path(views_panel.CENTRIFUGE_URL.lstrip("/"), views_panel.centrifuge_js),
    path(views_panel.CHART_URL.lstrip("/"), views_panel.chart_js),
    path("api/events/", views.ingest),
    path("centrifugo/connect/", views_centrifugo.connect),
    path("centrifugo/refresh/", views_centrifugo.refresh),
    path("centrifugo/subscribe/", views_centrifugo.subscribe),
    path("centrifugo/rpc/", views_centrifugo.rpc),
]
