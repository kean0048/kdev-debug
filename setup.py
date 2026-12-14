from setuptools import Extension, setup

setup(ext_modules=[Extension(
    "dmesg_agent._fast", ["dmesg_agent/_fast.c"],
    extra_compile_args=["-O3"] if __import__("sys").platform != "win32" else [],
)])
