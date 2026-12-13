# 创维电视Root提权工具
## 适应于有cmdexecutor文件的电视进行提权

### 环境配置
```
apk add android-tools
apk add python3
```
### 常用命令
```
python3 jdwp_shi.py #Shizuku提权Root
python3 jdwp_socket.py 'Command' #执行Shell命令
```
### 一键提权
```
chmod 755 start-one.sh
./start-one.sh
#第一次执行之后,以后只需要执行这个
chmod 755 start.sh
./start.sh
```
