import ipaddress

from veridir.models import Entity


def canonical_entity(entity: Entity) -> Entity:
    identifier = entity.id
    if entity.kind == "ip":
        identifier = str(ipaddress.ip_address(identifier))
    elif entity.kind == "host" or (
        entity.kind == "other" and "." in identifier and "/" not in identifier
    ):
        identifier = identifier.removesuffix(".").lower()
    return entity.model_copy(update={"id": identifier})


def same_entity(left: Entity, right: Entity) -> bool:
    left, right = canonical_entity(left), canonical_entity(right)
    if left.kind != right.kind or left.id != right.id or left.host_scope != right.host_scope:
        return False
    # No implicit wildcard and no cross-host resolution in v1.
    return left.host_scope is not None
