"""Testler için kullanıcı yardımcıları (bkz. core/rbac.py).

RBAC'tan önce testler panel kullanıcısını `is_staff=True` ile oluşturuyordu; artık panel yetkisi
rollerden gelir. `make_operator` eski "tam yetkili panel kullanıcısının" karşılığını kurar
(migration'ın mevcut staff kullanıcılarına verdiği roller); dar bir rol denemek için `roles` verilir.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group

from . import rbac


def make_operator(username, password="x", roles=None, **extra):
    user = get_user_model().objects.create_user(username, password=password, **extra)
    names = rbac.LEGACY_STAFF_ROLES if roles is None else list(roles)
    user.groups.add(*Group.objects.filter(name__in=names))
    # İzin önbelleği taze kalsın diye veritabanından yeniden yükle.
    return get_user_model().objects.get(pk=user.pk)
