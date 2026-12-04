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
def detect_point_with_bigger_x(p1, p2, p3):
    if p1.x > p2.x and p1.x > p3.x:
        return p1
    elif p2.x > p1.x and p2.x > p3.x:
        return p2
    elif p3.x > p1.x and p3.x > p2.x:
        return p3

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

