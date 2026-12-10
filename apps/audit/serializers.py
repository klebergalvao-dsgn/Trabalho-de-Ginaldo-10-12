from rest_framework import serializers

from apps.audit.services import label


class AuditLogSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    created_at = serializers.DateTimeField()
    actor_id = serializers.UUIDField(allow_null=True)
    action = serializers.CharField()
    label = serializers.SerializerMethodField()
    entity_type = serializers.CharField()
    entity_id = serializers.CharField()
    metadata = serializers.JSONField()

    def get_label(self, obj) -> str:
        return label(obj.action)
