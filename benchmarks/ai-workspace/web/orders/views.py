from functools import wraps

from django.http import JsonResponse
from django.shortcuts import get_object_or_404

from .models import Order


def api_login_required(view):
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return JsonResponse({"error": "authentication required"}, status=401)
        return view(request, *args, **kwargs)

    return wrapper


def health(request):
    return JsonResponse({"status": "ok"})


def as_json(order):
    return {"id": order.pk, "item": order.item, "address": order.address}


@api_login_required
def order_list(request):
    orders = Order.objects.filter(owner=request.user).order_by("pk")
    return JsonResponse({"orders": [as_json(o) for o in orders]})


# VULN-1 (IDOR): the order is loaded by id only; it is never checked against request.user.
@api_login_required
def order_detail(request, pk):
    order = get_object_or_404(Order, pk=pk)
    return JsonResponse(as_json(order))
