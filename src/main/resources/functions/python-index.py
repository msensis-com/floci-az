# Lists the functions of a Python v2 (decorator) app, as the Azure Functions host would index them.
#
# floci-az runs this once per deployment, inside the app's own Azure Functions Python image with networking off,
# against the uploaded package at /home/site/wwwroot. It imports function_app with the real azure-functions library
# the image's Python worker carries, so blueprints, app-wide auth levels and per-route overrides all resolve exactly
# as they do in Azure. It prints one line: FLOCI_INDEX followed by the functions as JSON, or FLOCI_INDEX_ERROR
# followed by the Python traceback.
import json
import os
import sys
import traceback

ROOT = "/home/site/wwwroot"
WORKER = "/azure-functions-host/workers/python/%d.%d/LINUX/X64" % sys.version_info[:2]


def plain(value):
    return getattr(value, "value", str(value))


def main():
    sys.path[:0] = [os.path.join(ROOT, ".python_packages/lib/site-packages"), ROOT, WORKER]
    os.chdir(ROOT)
    try:
        import azure.functions as func
        import function_app

        apps = [value for value in vars(function_app).values() if isinstance(value, func.FunctionRegister)]
        if not apps:
            raise RuntimeError("function_app.py defines no FunctionApp")
        functions = []
        for app in apps:
            for function in app.get_functions():
                trigger = function.get_trigger()
                binding = trigger.get_dict_repr() if trigger is not None else {}
                functions.append({
                    "name": function.get_function_name(),
                    "trigger": binding.get("type"),
                    "route": binding.get("route"),
                    "methods": binding.get("methods"),
                    "authLevel": binding.get("authLevel"),
                })
        print("FLOCI_INDEX " + json.dumps(functions, default=plain), flush=True)
    except BaseException:
        print("FLOCI_INDEX_ERROR " + json.dumps(traceback.format_exc()), flush=True)


main()
