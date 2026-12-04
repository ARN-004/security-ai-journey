# namedtuple یک tuple است (ثابت و ترتیب‌دار) که فیلدهایش اسم دارند.
# به‌جای event[1] می‌نویسی event.ip و کد خودش توضیح می‌دهد.
# برای رکوردهای هم‌شکل مناسب است
from collections import namedtuple
Event = namedtuple("Event", ["ip", "port"])
e = Event("1.2.3.4", 22)
e.ip        # '1.2.3.4'  (همان e[0])
e._asdict() # تبدیل به dict

# defaultdict یک dict است که برای کلیدِ نبوده، مقدار پیش‌فرض می‌سازد.
from collections import defaultdict
d = defaultdict(list)
d["a"].append(1)    # کلید a نبود؛ خودش [] ساخت و اضافه کرد

# معادل دستی اش:
if "a" not in d:
    d["a"] = []
d["a"].append(1)

# ----------------------------------------------------------------------------------
# tamrin 1
event = namedtuple("event", "x, y")
point1 = event(3, 5)
point2 = event(1, 1)
point3 = event(-3, 2)
def detect_point_with_bigger_x(*points):
    return max(points, key=lambda p: p.x)

result = detect_point_with_bigger_x(point1, point2, point3)
print (result, result._asdict())

# tamrin 2
sample = ["ali", "reza", "mamad", "mohsen", "aydin", 
          "jafar", "hossein", "mike", "amir", "kave", 
          "amin", "mina", "melika", "nahid", "hasan", "babak"]
group = defaultdict(list)
for name in sample:
    group[name[0]].append(name)

for key, name in group.items():
    print(f"{key} : {name}")

# tamrin 3
import pathlib
from bruteforce_detector.bruteforce_detector import analyze

log_file_addr = pathlib.Path(__file__).parent.parent / "sample" / "auth-sample.log"
with open(log_file_addr) as f:
    result = analyze(f,5)

failed_by_ip = {}
for _,ip,_,line_number,timestamp in result.list_of_failed:

    if ip not in failed_by_ip:
        failed_by_ip[ip] = []
    failed_by_ip[ip].append((line_number,timestamp))
