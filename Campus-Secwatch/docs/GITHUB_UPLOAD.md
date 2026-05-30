# GitHub 上传指南

目标仓库：`https://github.com/YounGnightKing/Campus-Secwatch`

## 一、准备工作

1. 安装 Git：<https://git-scm.com/downloads>
2. 登录 GitHub，确认你对目标仓库有写入权限。
3. 推荐安装 GitHub Desktop 或配置命令行认证。

> GitHub 现在不再支持用账号密码直接完成 Git HTTPS 推送。命令行推送时，如果提示输入密码，请使用 Personal Access Token，或改用 SSH。

## 二、远程仓库为空时：直接上传本项目

进入本项目目录：

```bash
cd Campus-Secwatch
```

初始化 Git：

```bash
git init
git add .
git commit -m "Initial commit: Campus SecWatch"
git branch -M main
git remote add origin https://github.com/YounGnightKing/Campus-Secwatch.git
git push -u origin main
```

## 三、远程仓库已有 README 或其他文件时：先克隆再复制

```bash
git clone https://github.com/YounGnightKing/Campus-Secwatch.git
cd Campus-Secwatch
```

把本压缩包中的项目文件复制到克隆出来的 `Campus-Secwatch` 文件夹中。如果系统提示同名文件，按需覆盖或手动合并。

然后提交：

```bash
git add .
git commit -m "Complete Campus SecWatch project code"
git push origin main
```

## 四、常见问题

### 1. `remote origin already exists`

说明本地已经配置过远程地址，执行：

```bash
git remote set-url origin https://github.com/YounGnightKing/Campus-Secwatch.git
```

再推送：

```bash
git push -u origin main
```

### 2. `non-fast-forward` 或 `rejected`

说明远程仓库已有提交，而本地历史不一致。推荐安全做法是先克隆远程仓库，再复制代码进去提交。

也可以在确认不会覆盖重要内容的情况下执行：

```bash
git pull origin main --allow-unrelated-histories
```

解决冲突后：

```bash
git add .
git commit -m "Merge remote repository"
git push origin main
```

### 3. 认证失败

HTTPS 推送需要 Personal Access Token；SSH 推送需要提前配置 SSH Key。

## 五、上传后检查

上传成功后，打开：

```text
https://github.com/YounGnightKing/Campus-Secwatch
```

确认能看到：

- `README.md`
- `src/campus_secwatch/`
- `config/rules.json`
- `data/sample_access.log`
- `tests/`
- `docs/`

然后可以在仓库页面的 About 区域添加简介：

```text
Campus SecWatch: 校园网络日志威胁检测开源平台
```

建议添加 Topics：

```text
security, log-analysis, threat-detection, python, flask, campus-network
```
