import asyncio
import os
import re
import asyncssh
from typing import Dict, List, Optional
from pathlib import Path
from astrbot.api.star import Star, register, Context
from astrbot.api.event import filter, AstrMessageEvent
import logging

logger = logging.getLogger("astrbot_plugin_scp")


@register("astrbot_plugin_scp", "whisleep", "SCP文件传输插件", "v1.0.0")
class SCPPlugin(Star):
    def __init__(self, context: Context, config: dict):
        super().__init__(context)
        self.config = config
        self.connections: Dict[str, dict] = {}  # 连接池: {server_alias: {conn, last_used}}
        self.server_configs: Dict[str, dict] = {}  # 服务器配置缓存

        # 加载服务器配置
        self._load_server_configs()

        # 启动连接清理任务
        self.cleanup_task = asyncio.create_task(self._cleanup_idle_connections())

    def _load_server_configs(self):
        """加载服务器配置"""
        servers = self.config.get("servers", [])
        for server in servers:
            alias = server.get("alias")
            if alias:
                self.server_configs[alias] = server
        logger.info(f"已加载 {len(self.server_configs)} 个服务器配置")

    async def _get_connection(self, server_alias: str) -> Optional[asyncssh.SSHClientConnection]:
        """获取或创建SSH连接"""
        # 检查缓存
        if server_alias in self.connections:
            conn_data = self.connections[server_alias]
            conn = conn_data["conn"]
            # 检查连接是否依然可用
            if not conn.is_closing():
                # 更新最后使用时间
                conn_data["last_used"] = asyncio.get_event_loop().time()
                return conn
            else:
                # 连接已意外关闭，清理缓存
                logger.info(f"服务器 {server_alias} 的缓存连接已失效，准备重连...")
                del self.connections[server_alias]

        # 获取服务器配置
        config = self.server_configs.get(server_alias)
        if not config:
            logger.error(f"服务器 {server_alias} 未配置")
            return None

        # 建立新连接
        try:
            connect_timeout = self.config.get("connect_timeout", 10)

            conn = await asyncssh.connect(
                host=config["host"],
                port=config.get("port", 22),
                username=config.get("username"),
                password=config.get("password") or None,
                client_keys=[config["private_key"]] if config.get("private_key") else None,
                known_hosts=None,
                connect_timeout=connect_timeout
            )

            # 缓存连接
            self.connections[server_alias] = {
                "conn": conn,
                "last_used": asyncio.get_event_loop().time()
            }

            logger.info(f"成功连接到服务器 {server_alias}")
            return conn

        except Exception as e:
            logger.error(f"连接服务器 {server_alias} 失败: {e}")
            return None

    def _validate_path_access(self, remote_path: str, allowed_dirs: List[str], server_alias: str) -> tuple:
        """验证路径访问权限"""
        # 1. 先规范化路径
        norm_path = os.path.normpath(remote_path)
        # 2. 修复关键问题：将 Windows 分隔符转换回 Linux 分隔符
        norm_path = norm_path.replace('\\', '/')

        # 防止路径遍历攻击
        if ".." in remote_path:
            return False, "禁止使用路径遍历"

        # 白名单校验
        for allowed_dir in allowed_dirs:
            allowed_norm = os.path.normpath(allowed_dir)
            allowed_norm = allowed_norm.replace('\\', '/')
            if norm_path.startswith(allowed_norm):
                return True, norm_path

        return False, f"路径 {norm_path} 不在服务器 {server_alias} 的允许访问目录中"

    def _check_file_extension(self, filename: str, allowed_exts: List[str]) -> bool:
        """检查文件扩展名"""
        if not allowed_exts:
            return True

        ext = Path(filename).suffix.lower().lstrip('.')
        return ext in [e.lower().lstrip('.') for e in allowed_exts]

    async def scp_upload(self, server_alias: str, local_path: str, remote_path: str, user_id: str) -> dict:
        """上传文件到指定服务器"""
        # 获取服务器配置
        config = self.server_configs.get(server_alias)
        if not config:
            return {"success": False, "message": f"服务器 {server_alias} 未配置"}

        # 验证目标路径
        allowed_dirs = config.get("allowed_upload_dirs", [])
        is_valid, norm_path = self._validate_path_access(remote_path, allowed_dirs, server_alias)
        if not is_valid:
            return {"success": False, "message": norm_path}

        # 检查文件扩展名
        filename = os.path.basename(remote_path)
        allowed_exts = self.config.get("allowed_file_extensions", [])
        if not self._check_file_extension(filename, allowed_exts):
            return {"success": False, "message": f"不允许的文件类型: {filename}"}

        # 获取SSH连接
        conn = await self._get_connection(server_alias)

        if not conn:
            return {"success": False, "message": "连接服务器失败"}

        # 检查本地文件是否存在
        if not os.path.exists(local_path):
            return {"success": False, "message": "本地文件不存在"}

        # 检查文件大小
        local_size = os.path.getsize(local_path)
        max_size = self.config.get("max_file_size_mb", 50) * 1024 * 1024
        if local_size > max_size:
            return {"success": False, "message": f"文件过大: {local_size} > {max_size} bytes"}

        try:
            async with conn.start_sftp_client() as sftp:
                # 创建远程目录
                remote_dir = os.path.dirname(norm_path)
                try:
                    await sftp.mkdir(remote_dir, parents=True, exist_ok=True)
                except:
                    pass

                # 执行上传
                await sftp.put(local_path, norm_path)

                logger.info(f"上传成功: {local_path} -> {server_alias}:{norm_path} ({local_size} bytes)")
                return {
                    "success": True,
                    "message": f"上传成功到 {server_alias}",
                    "bytes": local_size
                }

        except Exception as e:
            logger.error(f"上传失败: {e}")
            return {"success": False, "message": f"上传失败: {str(e)}"}

    async def scp_download(self, server_alias: str, remote_path: str, user_id: str) -> dict:
        """从服务器下载文件"""
        # 获取服务器配置
        config = self.server_configs.get(server_alias)
        if not config:
            return {"success": False, "message": f"服务器 {server_alias} 未配置"}

        # 验证源路径
        allowed_dirs = config.get("allowed_download_dirs", [])
        is_valid, norm_path = self._validate_path_access(remote_path, allowed_dirs, server_alias)
        if not is_valid:
            return {"success": False, "message": norm_path}

        # 检查文件扩展名
        filename = os.path.basename(remote_path)
        allowed_exts = self.config.get("allowed_file_extensions", [])
        if not self._check_file_extension(filename, allowed_exts):
            return {"success": False, "message": f"不允许的文件类型: {filename}"}

        # 获取SSH连接
        conn = await self._get_connection(server_alias)
        if not conn:
            return {"success": False, "message": "连接服务器失败"}

        try:
            # 准备本地目录
            download_dir = self.config.get("download_cache_dir", "")
            if not download_dir:
                download_dir = os.path.join(os.path.dirname(__file__), "downloads")
            os.makedirs(download_dir, exist_ok=True)

            # 本地文件路径
            local_path = os.path.join(download_dir, f"{user_id}_{filename}")

            async with conn.start_sftp_client() as sftp:
                # 检查远程文件是否存在
                try:
                    stat = await sftp.stat(norm_path)
                except asyncssh.SFTPError:
                    return {"success": False, "message": "远程文件不存在"}

                # 检查文件大小
                remote_size = stat.size
                max_size = self.config.get("max_file_size_mb", 50) * 1024 * 1024
                if remote_size > max_size:
                    return {"success": False, "message": f"文件过大: {remote_size} > {max_size} bytes"}

                # 执行下载
                await sftp.get(norm_path, local_path)

                logger.info(f"下载成功: {server_alias}:{norm_path} -> {local_path} ({remote_size} bytes)")
                return {
                    "success": True,
                    "message": f"下载成功: {filename}",
                    "local_path": local_path,
                    "bytes": remote_size
                }

        except Exception as e:
            logger.error(f"下载失败: {e}")
            return {"success": False, "message": f"下载失败: {str(e)}"}

    async def scp_list_dir(self, server_alias: str, remote_path: str) -> dict:
        """列出远程目录内容"""
        # 获取服务器配置
        config = self.server_configs.get(server_alias)
        if not config:
            return {"success": False, "message": f"服务器 {server_alias} 未配置", "files": []}

        # 验证路径（合并上传和下载目录）
        allowed_dirs = config.get("allowed_upload_dirs", [])
        allowed_dirs.extend(config.get("allowed_download_dirs", []))
        is_valid, norm_path = self._validate_path_access(remote_path, allowed_dirs, server_alias)
        if not is_valid:
            return {"success": False, "message": norm_path, "files": []}

        # 获取SSH连接
        conn = await self._get_connection(server_alias)
        if not conn:
            return {"success": False, "message": "连接服务器失败", "files": []}

        try:
            async with conn.start_sftp_client() as sftp:
                files = []
                for entry in await sftp.listdir(norm_path):
                    # entry_path = os.path.join(norm_path, entry)
                    entry_path = f"{norm_path.rstrip('/')}/{entry}"
                    stat = await sftp.stat(entry_path)

                    files.append({
                        "name": entry,
                        "is_dir": stat.type == 2,
                        "size": stat.size,
                        "mtime": stat.mtime
                    })

                return {"success": True, "files": files}

        except Exception as e:
            logger.error(f"列目录失败: {e}")
            return {"success": False, "message": str(e), "files": []}

    # @filter.permission_type(filter.PermissionType.ADMIN)
    # 不适用。因为本插件是配合消息合并插件进行使用的，一般用法为先发送文件再发送/scp命令.
    # 但是发送文件时就已经判定不通过这条命令，会被剔除出白名单，后续文件合并/scp也不会触发这个过滤器
    # 所以这里采用在内部进行命令判定！
    # @filter.command("scp")
    # async def scp_cmd(self, event: AstrMessageEvent):
    #     """
    #     SCP文件传输命令
    #
    #     用法:
    #     /scp servers                        - 查看服务器列表
    #     /scp put [服务器别名] <远程路径>    - 上传文件（需先发送文件）
    #     /scp get [服务器别名] <远程路径>    - 下载文件
    #     /scp ls [服务器别名] <远程路径>     - 列出目录
    #     """
    #     # 手动进行scp匹配而不是通过filter
    #     chain_text = ""
    #     messages = event.get_messages()
    #     for component in messages:
    #         if hasattr(component, "text") and component.text:
    #             chain_text += component.text
    #
    #     if not chain_text.strip().startswith(("/scp", "scp")):
    #         return
    #
    #     logger.info(f"messages:{messages}")
        # raw_msg = chain_text.strip()
        # # 解析命令
        # match = re.match(r'^/?scp\s+(\w+)\s*(.*)', raw_msg, re.IGNORECASE)
        # if not match:
        #     yield event.plain_result(
        #         "SCP文件传输\n"
        #         "用法:\n"
        #         "  /scp servers                      - 查看服务器列表\n"
        #         "  /scp put [服务器] <远程路径>     - 上传文件（先发送文件）\n"
        #         "  /scp get [服务器] <远程路径>     - 下载文件\n"
        #         "  /scp ls [服务器] <远程路径>      - 列出目录"
        #     )
        #     return
        #
        # action = match.group(1).lower()
        # args = match.group(2).strip()
        #
        # # 处理servers命令
        # if action == "servers":
        #     if not self.server_configs:
        #         yield event.plain_result("未配置任何服务器")
        #         return
        #
        #     output = "已配置的服务器：\n\n"
        #     for alias, config in self.server_configs.items():
        #         default_mark = " (默认)" if alias == self.config.get("default_server") else ""
        #         output += f"• {alias}{default_mark}\n"
        #         output += f"  主机: {config['host']}:{config.get('port', 22)}\n"
        #         output += f"  用户: {config.get('username', 'N/A')}\n\n"
        #
        #     yield event.plain_result(output)
        #     return
        #
        # # 处理put命令（上传）
        # if action == "put":
        #
        #     local_file_path = None
        #     file_name = None
        #
        #     for component in messages:
        #         if isinstance(component, Comp.File):
        #             local_file_path = component.file
        #             file_name = component.name
        #             break
        #
        #     if not local_file_path:
        #         yield event.plain_result("请先发送要上传的文件，然后执行: /scp put [服务器别名] <远程路径>")
        #         return
        #
        #     # 解析服务器别名和路径
        #     parts = args.split(maxsplit=1)
        #     if len(parts) == 2:
        #         server_alias, remote_path = parts
        #     elif len(parts) == 1:
        #         # 只提供路径，使用默认服务器
        #         server_alias = self.config.get("default_server", "")
        #         remote_path = parts[0]
        #         if not server_alias:
        #             yield event.plain_result("未指定服务器别名且未配置默认服务器")
        #             return
        #     else:
        #         # 使用默认服务器和默认路径
        #         server_alias = self.config.get("default_server", "")
        #         remote_path = f"/tmp/{file_name}"
        #         if not server_alias:
        #             yield event.plain_result("请指定服务器别名或配置默认服务器")
        #             return
        #
        #     yield event.plain_result(f"正在上传 {file_name} 到 {server_alias}:{remote_path}...")
        #     result = await self.scp_upload(server_alias, local_file_path, remote_path, user_id)
        #
        #     if result["success"]:
        #         yield event.plain_result(f"✅ {result['message']}\n大小: {result['bytes']} bytes")
        #     else:
        #         yield event.plain_result(f"❌ {result['message']}")
        #     return
        #
        # # 处理get命令（下载）
        # if action == "get":
        #     # 解析服务器别名和路径
        #     parts = args.split(maxsplit=1)
        #     if len(parts) == 2:
        #         server_alias, remote_path = parts
        #     elif len(parts) == 1:
        #         server_alias = self.config.get("default_server", "")
        #         remote_path = parts[0]
        #         if not server_alias:
        #             yield event.plain_result("未指定服务器别名且未配置默认服务器")
        #             return
        #     else:
        #         yield event.plain_result("请指定要下载的文件路径: /scp get [服务器别名] <远程路径>")
        #         return
        #
        #     yield event.plain_result(f"正在从 {server_alias} 下载 {remote_path}...")
        #     result = await self.scp_download(server_alias, remote_path, user_id)
        #
        #     if result["success"]:
        #         # 发送文件给用户
        #         yield event.chain_result([
        #             Comp.Plain(f"✅ {result['message']}\n大小: {result['bytes']} bytes"),
        #             Comp.File.fromFileSystem(path=result["local_path"], name=os.path.basename(remote_path))
        #         ])
        #     else:
        #         yield event.plain_result(f"❌ {result['message']}")
        #     return
        #
        # # 处理ls命令（列目录）
        # if action == "ls":
        #     # 解析服务器别名和路径
        #     parts = args.split(maxsplit=1)
        #     if len(parts) == 2:
        #         server_alias, remote_path = parts
        #     elif len(parts) == 1:
        #         server_alias = self.config.get("default_server", "")
        #         remote_path = parts[0]
        #         if not server_alias:
        #             yield event.plain_result("未指定服务器别名且未配置默认服务器")
        #             return
        #     else:
        #         # 使用默认服务器和根目录
        #         server_alias = self.config.get("default_server", "")
        #         remote_path = "/"
        #         if not server_alias:
        #             yield event.plain_result("请指定服务器别名或配置默认服务器")
        #             return
        #
        #     result = await self.scp_list_dir(server_alias, remote_path, user_id)
        #
        #     if result["success"]:
        #         output = f"📁 目录: {server_alias}:{remote_path}\n\n"
        #         for f in result["files"]:
        #             icon = "📁" if f["is_dir"] else "📄"
        #             size_str = f"{f['size']} bytes" if not f["is_dir"] else ""
        #             output += f"{icon} {f['name']} {size_str}\n"
        #
        #         yield event.plain_result(output)
        #     else:
        #         yield event.plain_result(f"❌ {result['message']}")
        #     return
        #
        # # 未知命令
        # yield event.plain_result(f"未知操作: {action}\n使用 /scp 查看帮助")
    @filter.permission_type(filter.PermissionType.ADMIN)
    @filter.command("scp")
    async def scp_cmd(self, event: AstrMessageEvent):
        """
        SCP命令
        用法:
        /scp servers                        - 查看服务器列表
        /scp ls [服务器别名] <远程路径>     - 列出目录
        """
        raw_msg = event.get_message_str()
        # 解析命令
        match = re.match(r'^/?scp\s+(\w+)\s*(.*)', raw_msg, re.IGNORECASE)
        if not match:
            yield event.plain_result(
                "SCP文件传输\n"
                "用法:\n"
                "  /scp servers                      - 查看服务器列表\n"
                "  /scp ls [服务器] <远程路径>      - 列出目录"
            )
            return

        action = match.group(1).lower()
        args = match.group(2).strip()

        # 处理servers命令
        if action == "servers":
            if not self.server_configs:
                yield event.plain_result("未配置任何服务器")
                return

            output = "已配置的服务器：\n\n"
            for alias, config in self.server_configs.items():
                default_mark = " (默认)" if alias == self.config.get("default_server") else ""
                output += f"• {alias}{default_mark}\n"
                output += f"  主机: {config['host']}:{config.get('port', 22)}\n"
                output += f"  用户: {config.get('username', 'N/A')}\n\n"

            yield event.plain_result(output)
            return

        # 处理ls命令（列目录）
        if action == "ls":
            # 解析服务器别名和路径
            parts = args.split(maxsplit=1)
            if len(parts) == 2:
                server_alias, remote_path = parts
            elif len(parts) == 1:
                server_alias = self.config.get("default_server", "")
                remote_path = parts[0]
                if not server_alias:
                    yield event.plain_result("未指定服务器别名且未配置默认服务器")
                    return
            else:
                # 使用默认服务器和根目录
                server_alias = self.config.get("default_server", "")
                remote_path = "/"
                if not server_alias:
                    yield event.plain_result("请指定服务器别名或配置默认服务器")
                    return

            result = await self.scp_list_dir(server_alias, remote_path)

            if result["success"]:
                output = f"📁 目录: {server_alias}:{remote_path}\n\n"
                for f in result["files"]:
                    icon = "📁" if f["is_dir"] else "📄"
                    size_str = f"{f['size']} bytes" if not f["is_dir"] else ""
                    output += f"{icon} {f['name']} {size_str}\n"

                yield event.plain_result(output)
            else:
                yield event.plain_result(f"❌ {result['message']}")
            return

        # 未知命令
        yield event.plain_result(f"未知操作: {action}\n使用 /scp 查看帮助")

    async def _cleanup_idle_connections(self):
        """清理空闲连接"""
        idle_timeout = self.config.get("idle_timeout", 30) * 60  # 转换为秒
        current_time = asyncio.get_event_loop().time()

        to_remove = []
        for alias, conn_data in self.connections.items():
            if current_time - conn_data["last_used"] > idle_timeout:
                to_remove.append(alias)

        for alias in to_remove:
            try:
                conn_data = self.connections.pop(alias)
                await conn_data["conn"].close()
                logger.info(f"已断开并清理空闲连接: {alias}")
            except Exception as e:
                logger.error(f"清理连接失败 {alias}: {e}")

    async def terminate(self):
        """插件终止时清理资源"""
        # 取消清理任务
        if hasattr(self, 'cleanup_task') and self.cleanup_task:
            self.cleanup_task.cancel()
            try:
                await self.cleanup_task
            except asyncio.CancelledError:
                pass

        # 关闭所有SSH连接
        for alias, conn_data in self.connections.items():
            try:
                await conn_data["conn"].close()
                logger.info(f"已关闭连接: {alias}")
            except Exception as e:
                logger.error(f"关闭连接失败 {alias}: {e}")

        self.connections.clear()

    @filter.permission_type(filter.PermissionType.ADMIN)
    @filter.llm_tool(name="scp_upload")
    async def scp_upload_tool(self, event: AstrMessageEvent, server_alias: str = "", remote_path: str = "",
                              local_path: str = "") -> str:
        """
        Upload a file to a remote SSH server via SFTP.

        Args:
            server_alias (string): Optional. The server alias configured in the plugin (e.g., "prod-server"). If not provided, uses the default server.
            remote_path (string): The remote file path to upload to (must be in allowed_upload_dirs).
            local_path (string): The local file path on the bot server.
        """
        user_id = event.get_sender_id()

        # Check if default server should be used
        if not server_alias:
            server_alias = self.config.get("default_server", "")
            if not server_alias:
                return "错误：未指定服务器别名且未配置默认服务器"

        if not os.path.exists(local_path):
            return f"错误：本地文件不存在: {local_path}"
        local_file_path = local_path
        file_name = os.path.basename(local_path)

        # Execute upload
        result = await self.scp_upload(server_alias, local_file_path, remote_path, user_id)

        if result["success"]:
            return f"✅ 上传成功到 {server_alias}:{remote_path}\n文件: {file_name}\n大小: {result['bytes']} bytes"
        else:
            return f"❌ 上传失败: {result['message']}"

    @filter.permission_type(filter.PermissionType.ADMIN)
    @filter.llm_tool(name="scp_download")
    async def scp_download_tool(self, event: AstrMessageEvent, server_alias: str = "", remote_path: str = "") -> str:
        """
        Download a file from a remote SSH server via SFTP and send it to the user.

        Args:
            server_alias (string): Optional. The server alias configured in the plugin (e.g., "prod-server"). If not provided, uses the default server.
            remote_path (string): The remote file path to download (must be in allowed_download_dirs).
        """
        user_id = event.get_sender_id()

        # Check if default server should be used
        if not server_alias:
            server_alias = self.config.get("default_server", "")
            if not server_alias:
                return "错误：未指定服务器别名且未配置默认服务器"

        # Execute download
        result = await self.scp_download(server_alias, remote_path, user_id)

        if result["success"]:
            return f"✅ 下载成功: 远程路径{server_alias}:{os.path.basename(remote_path)}, 本地路径{result['local_path']}\n大小: {result['bytes']} bytes"
        else:
            return f"❌ 下载失败: {result['message']}"

    @filter.permission_type(filter.PermissionType.ADMIN)
    @filter.llm_tool(name="scp_list_dir")
    async def scp_list_dir_tool(self, event: AstrMessageEvent, server_alias: str, remote_path: str) -> str:
        """
        List files and directories in a remote path on the SSH server.

        Args:
            server_alias (string): The server alias configured in the plugin (e.g., "prod-server").
            remote_path (string): The remote directory path to list (must be in allowed dirs).
        """
        user_id = event.get_sender_id()

        # Check if default server should be used
        if not server_alias:
            server_alias = self.config.get("default_server", "")
            if not server_alias:
                return "错误：未指定服务器别名且未配置默认服务器"

        # Execute directory listing
        result = await self.scp_list_dir(server_alias, remote_path)

        if result["success"]:
            output = f"📁 目录: {server_alias}:{remote_path}\n\n"
            for f in result["files"]:
                icon = "📁" if f["is_dir"] else "📄"
                size_str = f"{f['size']} bytes" if not f["is_dir"] else ""
                output += f"{icon} {f['name']} {size_str}\n"
            return output
        else:
            return f"❌ 列目录失败: {result['message']}"

    @filter.permission_type(filter.PermissionType.ADMIN)
    @filter.llm_tool(name="scp_servers")
    async def scp_servers_tool(self, event: AstrMessageEvent) -> str:
        """
        List all configured SSH servers in the SCP plugin.
        Returns server alias, host, port, and username information.
        """
        if not self.server_configs:
            return "未配置任何服务器"

        output = "已配置的服务器：\n\n"
        for alias, config in self.server_configs.items():
            default_mark = " (默认)" if alias == self.config.get("default_server") else ""
            output += f"• {alias}{default_mark}\n"
            output += f"  主机: {config['host']}:{config.get('port', 22)}\n"
            output += f"  用户: {config.get('username', 'N/A')}\n\n"

        return output