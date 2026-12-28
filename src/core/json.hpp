#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace aib {

class Json {
 public:
  enum class Type : uint8_t {
    Null,
    Bool,
    Int,
    Double,
    String,
    Array,
    Object,
  };

  using Array = std::vector<Json>;
  using Object = std::vector<std::pair<std::string, Json>>;

  Json() = default;
  Json(std::nullptr_t) : data_(nullptr) {}
  Json(bool v) : data_(v) {}

  template <typename T>
    requires(std::is_integral_v<T> && !std::is_same_v<std::remove_cv_t<T>, bool>)
  Json(T v) : data_(static_cast<int64_t>(v)) {}

  Json(double v) : data_(v) {}
  Json(const char* v) : data_(std::string(v ? v : "")) {}
  Json(std::string_view v) : data_(std::string(v)) {}
  Json(std::string v) : data_(std::move(v)) {}
  Json(Array v) : data_(std::move(v)) {}
  Json(Object v) : data_(std::move(v)) {}
  Json(const std::vector<std::string>& v) {
    Array a;
    a.reserve(v.size());
    for (const auto& s : v) a.emplace_back(s);
    data_ = std::move(a);
  }

  static Json object() { return Json(Object{}); }
  static Json object(std::initializer_list<std::pair<std::string, Json>> init) {
    Object o;
    o.reserve(init.size());
    for (const auto& kv : init) o.emplace_back(kv.first, kv.second);
    return Json(std::move(o));
  }
  static Json array() { return Json(Array{}); }
  static Json array(std::initializer_list<Json> init) {
    Array a;
    a.reserve(init.size());
    for (const auto& v : init) a.push_back(v);
    return Json(std::move(a));
  }

  Type type() const noexcept { return static_cast<Type>(data_.index()); }

  bool is_null() const noexcept { return type() == Type::Null; }
  bool is_boolean() const noexcept { return type() == Type::Bool; }
  bool is_number_integer() const noexcept { return type() == Type::Int; }
  bool is_number_float() const noexcept { return type() == Type::Double; }
  bool is_number() const noexcept {
    Type t = type();
    return t == Type::Int || t == Type::Double;
  }
  bool is_string() const noexcept { return type() == Type::String; }
  bool is_array() const noexcept { return type() == Type::Array; }
  bool is_object() const noexcept { return type() == Type::Object; }

  bool empty() const noexcept;
  size_t size() const noexcept;

  bool as_bool(bool def = false) const noexcept;
  int64_t as_int(int64_t def = 0) const noexcept;
  double as_double(double def = 0.0) const noexcept;
  const std::string& as_string_ref() const noexcept;
  std::string as_string(std::string_view def = {}) const;

  const Array& as_array() const noexcept;
  Array& as_array_mut();
  const Object& as_object() const noexcept;
  Object& as_object_mut();

  bool contains(std::string_view key) const noexcept;
  const Json* find(std::string_view key) const noexcept;
  Json* find_mut(std::string_view key) noexcept;

  const Json& operator[](std::string_view key) const noexcept;
  const Json& operator[](const char* key) const noexcept {
    return (*this)[std::string_view(key ? key : "")];
  }
  const Json& operator[](const std::string& key) const noexcept {
    return (*this)[std::string_view(key)];
  }
  Json& operator[](std::string_view key);
  Json& operator[](const char* key) {
    return (*this)[std::string_view(key ? key : "")];
  }
  Json& operator[](const std::string& key) {
    return (*this)[std::string_view(key)];
  }

  const Json& operator[](size_t idx) const noexcept;
  Json& operator[](size_t idx);
  const Json& operator[](int idx) const noexcept {
    return idx >= 0 ? (*this)[static_cast<size_t>(idx)] : null_singleton();
  }
  Json& operator[](int idx) {
    return (*this)[idx >= 0 ? static_cast<size_t>(idx) : size()];
  }

  std::string value_str(std::string_view key, std::string_view def = {}) const;
  int64_t value_int(std::string_view key, int64_t def = 0) const noexcept;
  double value_double(std::string_view key, double def = 0.0) const noexcept;
  bool value_bool(std::string_view key, bool def = false) const noexcept;

  void push_back(Json v);
  template <typename... Args>
  Json& emplace_back(Args&&... args) {
    auto& a = as_array_mut();
    return a.emplace_back(std::forward<Args>(args)...);
  }
  void set(std::string_view key, Json v);

  bool operator==(const Json& o) const noexcept;
  bool operator==(std::nullptr_t) const noexcept { return is_null(); }
  bool operator==(bool v) const noexcept { return is_boolean() && std::get<bool>(data_) == v; }
  bool operator==(int v) const noexcept { return is_number_integer() && std::get<int64_t>(data_) == v; }
  bool operator==(int64_t v) const noexcept { return is_number_integer() && std::get<int64_t>(data_) == v; }
  bool operator==(std::string_view v) const noexcept {
    return is_string() && std::get<std::string>(data_) == v;
  }
  bool operator==(const char* v) const noexcept {
    return is_string() && v != nullptr && std::get<std::string>(data_) == v;
  }
  bool operator==(const std::string& v) const noexcept {
    return is_string() && std::get<std::string>(data_) == v;
  }

  static std::optional<Json> parse(std::string_view input, std::string* err = nullptr);
  std::string dump(int indent = -1) const;

  static const Json& null_singleton() noexcept;

 private:
  using Storage = std::variant<std::nullptr_t, bool, int64_t, double, std::string, Array, Object>;
  Storage data_{nullptr};
};

}  // namespace aib
