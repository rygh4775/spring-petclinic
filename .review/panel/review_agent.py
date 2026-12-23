#!/usr/bin/env python3
"""Old location of ../review_agents/review_agent.py, kept until the workflow calls the new one."""
import os
import runpy
import sys

target = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "review_agents")
sys.path.insert(0, target)
sys.argv[0] = os.path.join(target, os.path.basename(__file__))
runpy.run_path(sys.argv[0], run_name="__main__")
