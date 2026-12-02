"""业务路由汇总：所有模块共用一套资源路由，由领域服务完成分派。

注意注册顺序：带固定前缀的工作流/跨模块路由必须先于通用资源路由注册，
否则 /api/{module}/{entry_id} 会先匹配 /api/handover/...、/api/cross/...
并把非数字末段当作 entry_id 校验成 422。
"""
from app.routers import handover, cross_module, resource

ROUTERS = [handover, cross_module, resource]
