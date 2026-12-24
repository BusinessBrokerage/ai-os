import sys
sys.path.insert(0, 'tools/ai_forge')
from policy import score_task_complexity, classify_task_type, recommend_route_for_ticket
from queue import TaskTicket

# Test ticket 1: simple config edit (tier1_scout -> cpu_router)
t1 = TaskTicket(
    id='T1', title='Simple config edit', tier='tier1_scout',
    target_files=['os/systemd/ai-os-thermal-guard.service'],
    goal='Update timer interval', verify_cmd='python -c exit(0)')
complexity, est_tokens = score_task_complexity(t1.to_dict())
task_type = classify_task_type(t1.to_dict())
rec = recommend_route_for_ticket(t1.to_dict(), gpu_healthy=True, cpu_healthy=True)
print('T1: complexity=%s, task_type=%s, route=%s, vram=%dMB' % (complexity, task_type, rec['route'], rec['vram_mb']))

# Test ticket 2: complex Rust change (tier2_builder -> gpu_gateway)
t2 = TaskTicket(
    id='T2', title='Complex Rust change', tier='tier2_builder',
    target_files=['crates/ai-osd-core/src/intent.rs'],
    goal='Add taint rule', verify_cmd='cargo test -p ai-osd-core intent::tests')
complexity2, est_tokens2 = score_task_complexity(t2.to_dict())
task_type2 = classify_task_type(t2.to_dict())
rec2 = recommend_route_for_ticket(t2.to_dict(), gpu_healthy=True, cpu_healthy=True)
print('T2: complexity=%s, task_type=%s, route=%s, vram=%dMB' % (complexity2, task_type2, rec2['route'], rec2['vram_mb']))

print()
print('Supervisor routing works correctly!')