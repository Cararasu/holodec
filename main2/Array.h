#pragma once

#include "Header.h"
#include <vector>
#include <map>
#include <unordered_map>
#include <optional>

namespace holodec {

	struct Allocator {
		void* (*allocate)(size_t size, size_t alignment);
		void* (*reallocate)(void* data, size_t size, size_t alignment);
		void(*free)(void* data);
	};

	extern Allocator nop_allocator;

	template<typename T>
	inline T* t_allocate(Allocator* allocator, size_t count) {
		if (allocator) return reinterpret_cast<T*> (allocator->allocate(count * sizeof(T), alignof (T)));
		else return reinterpret_cast<T*> (malloc(count * sizeof(T)));
	}
	template<typename T>
	inline T* t_reallocate(Allocator* allocator, T* old_ptr, size_t count) {
		if (allocator) return reinterpret_cast<T*> (allocator->reallocate(old_ptr, count * sizeof(T), alignof (T)));
		else return reinterpret_cast<T*> (realloc(old_ptr, count * sizeof(T)));
	}
	template<typename T>
	inline void t_free(Allocator* allocator, T* ptr) {
		if (allocator) allocator->free(ptr);
		else free(ptr);
	}

	template<typename T>
	struct Array;
	template<typename T>
	using DynArray = std::vector<T>;
	template<typename T, u32 LOCALSIZE = 4>
	struct StaticDynArray;
	template<typename T>
	struct IdArray;
	template<typename T>
	struct IdPtrArray;
	template<typename T>
	struct UIdArray;
	template<typename T>
	struct UIdPtrArray;

	template<typename S, typename T>
	using Map = std::map<S, T>;

	template<typename S, typename T>
	using MultiMap = std::unordered_multimap<S, T>;

	template<typename T>
	struct Array {

		size_t size = 0;
		T* data = nullptr;
		Allocator* allocator = nullptr;

		typedef T* iterator;

		void free() {
			if (data) {
				for (size_t i = 0; i < size; i++) {
					data[i].~T();
					t_free<T>(allocator, data);
				}
				size = 0;
				data = nullptr;
			}
		}

		Array(Allocator* allocator = nullptr) : size(0), data(nullptr), allocator(allocator) {}

		Array(size_t size, Allocator* allocator) : size(size), data(nullptr), allocator(allocator) {
			if (size) {
				data = t_allocate<T>(allocator, size);
				for (int i = 0; i < size; i++) {
					new (&data[i]) T;
				}
			}
		}
		Array(size_t size, const T& ele, Allocator* allocator) : size(size), data(nullptr), allocator(allocator) {
			if (size) {
				data = t_allocate<T>(allocator, size);
				for (size_t i = 0; i < size; i++) {
					new (&data[i]) T(ele);
				}
			}
		}
		Array(const Array<T>& array) : size(array.size), data(nullptr), allocator(array.allocator) {
			if (size) {
				data = t_allocate<T>(allocator, size);
				for (int i = 0; i < array.size; i++) {
					new (&data[i]) T(array.data[i]);
				}
			}
		}
		Array(const Array<T>&& array) : size(array.size), data(array.data), allocator(array.allocator) {
			array.size = 0;
			array.data = nullptr;
		}
		Array<T>& operator= (const std::initializer_list<T> init_list) {
			free();
			size = init_list.size();
			if (size) {
				data = t_allocate<T>(allocator, size);

				for (int i = 0; i < init_list.size(); i++) {
					new (&data[i]) T(init_list[i]);
				}
			}
			return *this;
		}
		Array<T>& operator= (const Array<T>& array) {
			free();
			data = nullptr;
			size = array.size;
			if (size) {
				data = t_allocate<T>(allocator, size);

				for (int i = 0; i < array.size; i++) {
					new (&data[i]) T(std::move(array[i]));
					i++;
				}
			}
			return *this;
		}
		Array<T>& operator= (Array<T>&& array) {
			free();
			data = array.data;
			array.data = nullptr;
			size = array.size;
			array.size = 0;
			allocator = array.allocator;
			return *this;
		}
		~Array() {
			free();
		}
		void resize(size_t size, const T& ele) {
			data = t_reallocate<T>(allocator, data, size);
			for (size_t i = this->size; i < size; i++) {
				new (data[i]) T(ele);
			}
			this->size = size;
		}

		T& operator[] (size_t i) {
			return data[i];
		}
		const T& operator[] (size_t i) const {
			return data[i];
		}
		iterator begin() {
			return data;
		}
		iterator end() {
			return data + size;
		}
		const iterator begin() const {
			return data;
		}
		const iterator end() const {
			return data + size;
		}
	};
	/*
	template<typename T> 
	struct DynArray {

		size_t size = 0, capacity = 0;
		T* data = nullptr;
		Allocator* allocator = nullptr;

		typedef T* iterator;

		void free() {
			if (data) {
				for (size_t i = 0; i < size; i++) {
					data[i].~T();
				}
				t_free<T>(allocator, data);
				size = 0;
				capacity = 0;
				data = nullptr;
			}
		}

		DynArray(Allocator* allocator = nullptr) : size(0), capacity(0), data(nullptr), allocator(allocator) {}

		DynArray(size_t size, Allocator* allocator) : size(size), capacity(0), data(nullptr), allocator(allocator) {
			if (size) {
				capacity = 8;
				while (capacity < size) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);
				for (int i = 0; i < size; i++) {
					new (&data[i]) T;
				}
			}
		}
		DynArray(size_t size, size_t capacity, Allocator* allocator) : size(size), capacity(capacity), data(nullptr), allocator(allocator) {
			if (size || capacity) {
				while (capacity < size) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);
				for (int i = 0; i < size; i++) {
					new (&data[i]) T;
				}
			}
		}
		DynArray(size_t size, const T& ele, Allocator* allocator) : size(size), capacity(8), data(nullptr), allocator(allocator) {
			if (size) {
				capacity = 8;
				while (capacity < size) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);
				for (size_t i = 0; i < size; i++) {
					new (&data[i]) T(ele);
				}
			}

		}
		DynArray(const DynArray<T>& array) : size(array.size), capacity(array.capacity), data(nullptr), allocator(array.allocator) {
			if (size) {
				data = t_allocate<T>(allocator, capacity);
				for (int i = 0; i < array.size; i++) {
					new (&data[i]) T(array.data[i]);
				}
			}
		}
		DynArray(const DynArray<T>&& array) : size(array.size), capacity(array.capacity), data(array.data), allocator(array.allocator) {
			array.size = 0;
			array.capacity = 0;
			array.data = nullptr;
		}
		DynArray<T>& operator= (const std::initializer_list<T> init_list) {
			free();
			capacity = 0;
			size = init_list.size();
			if (size) {
				capacity = 8;
				while (capacity < size) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);

				for (int i = 0; i < init_list.size(); i++) {
					new (&data[i]) T(init_list[i]);
				}
			}
			return *this;
		}
		DynArray<T>& operator= (const DynArray<T>& array) {
			free();
			data = nullptr;
			capacity = 0;
			size = array.size;
			if (size) {
				capacity = 8;
				while (capacity < size) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);

				for (int i = 0; i < array.size; i++) {
					new (&data[i]) T(array[i]);
					i++;
				}
			}
			return *this;
		}
		DynArray<T>& operator= (DynArray<T>&& array) {
			free();

			data = array.data;
			array.data = nullptr;
			size = array.size;
			array.size = 0;
			capacity = array.capacity;
			array.capacity = 0;
			allocator = array.allocator;
			return *this;
		}
		~DynArray() {
			free();
		}

		void reserve(size_t min_capacity) {
			if (min_capacity > this->capacity) {
				capacity = MAX(capacity, 8);
				while (capacity < min_capacity) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
		}
		void shrink(size_t min_capacity = 0) {
			if (!size && !min_capacity) {
				t_free<T>(allocator, data);
				data = nullptr;
				capacity = 0;
			}
			else if (min_capacity > this->capacity) {
				capacity = MAX(capacity, 8);
				while (capacity < min_capacity) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
		}
		void push_back(T&& ele) {
			size_t neededcap = size + 1;
			if (capacity < neededcap) {
				capacity = MAX(capacity, 8);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			new (&data[size++]) T(std::move(ele));
		}
		T* push_back(const T& ele) {
			size_t neededcap = size + 1;
			if (capacity < neededcap) {
				capacity = MAX(capacity, 8);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			new (&data[size]) T(ele);
			return &data[size++];
		}
		void push_back(T&& ele, size_t count) {
			size_t neededcap = size + count;
			if (capacity < neededcap) {
				capacity = MAX(capacity, 8);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			for (; size < neededcap; size++) {
				new (&data[size]) T(ele);
			}
		}
		void push_back(T& ele, size_t count) {
			size_t neededcap = size + count;
			if (capacity < neededcap) {
				capacity = MAX(capacity, 8);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			for (; size < neededcap; size++) {
				new (&data[size]) T(ele);
			}
		}
		template< class... Args >
		T* emplace_back(Args&&... args) {
			size_t neededcap = size + 1;
			if (capacity < neededcap) {
				capacity = MAX(capacity, 8);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			new (&data[size]) T(std::forward<Args>(args)...);
			return &data[size++];
		}
		void pop_back(size_t count = 1) {
			data[--size].~T();
		}
		T& front() {
			return data[0];
		}
		T& back() {
			return data[size - 1];
		}

		void clear() {
			for (size_t i = 0; i < size; i++) {
				data[i].~T();
			}
			size = 0;
		}
		void resize(size_t size, const T& ele) {
			if (size > capacity) {
				capacity = MAX(capacity, 8);
				while (capacity < size) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			for (size_t i = this->size; i < size; i++) {
				new (data[i]) T(ele);
			}
			this->size = size;
		}

		T& operator[] (size_t i) {
			return data[i];
		}
		const T& operator[] (size_t i) const {
			return data[i];
		}
		iterator begin() {
			return data;
		}
		iterator end() {
			return data + size;
		}
		const iterator begin() const {
			return data;
		}
		const iterator end() const {
			return data + size;
		}
	};*/

	template<typename T, u32 LOCAL_SIZE>
	struct StaticDynArray {

		size_t size = 0, capacity = 0;
		T* data = nullptr;
		Allocator* allocator = nullptr;
		T localarr[LOCAL_SIZE];


		T* get(size_t i) {
			return i < LOCAL_SIZE ? &localarr[i] : &data[i - LOCAL_SIZE];
		}
		void free() {
			for (size_t i = 0; i < size; i++) {
				get(i)->~T();
			}
			if (data) {
				t_free<T>(allocator, data);
				size = 0;
				capacity = 0;
				data = nullptr;
			}
		}

		StaticDynArray(Allocator* allocator = nullptr) : size(0), capacity(0), data(nullptr), allocator(allocator) {}

		StaticDynArray(const StaticDynArray<T, LOCAL_SIZE>& array) : size(array.size), capacity(array.capacity), data(nullptr), allocator(array.allocator) {
			if (size > LOCAL_SIZE) {
				size_t needed_cap = size - LOCAL_SIZE;
				capacity = MAX(capacity, LOCAL_SIZE);
				while (capacity < needed_cap) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);
			}
			for (int i = 0; i < array.size; i++) {
				new (get(i)) T(array[i]);
			}
		}
		StaticDynArray(const StaticDynArray<T, LOCAL_SIZE>&& array) : size(array.size), capacity(array.capacity), data(array.data), allocator(array.allocator) {
			memcpy(localarr, array.localarr, LOCAL_SIZE * sizeof(T));

			array.size = 0;
			array.capacity = 0;
			array.data = nullptr;
		}
		StaticDynArray<T, LOCAL_SIZE>& operator= (const std::initializer_list<T> init_list) {
			free();

			capacity = 0;
			size = init_list.size();
			if (size > LOCAL_SIZE) {
				size_t needed_cap = size - LOCAL_SIZE;
				capacity = MAX(capacity, LOCAL_SIZE);
				while (capacity < needed_cap) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);
			}
			for (int i = 0; i < init_list.size(); i++) {
				new (get(i)) T(init_list[i]);
			}
			return *this;
		}
		StaticDynArray<T, LOCAL_SIZE>& operator= (const StaticDynArray<T, LOCAL_SIZE>& array) {
			free();

			data = nullptr;
			capacity = 0;
			size = array.size;
			if (size > LOCAL_SIZE) {
				size_t needed_cap = size - LOCAL_SIZE;
				capacity = MAX(capacity, LOCAL_SIZE);
				while (capacity < needed_cap) capacity *= 2;
				data = t_allocate<T>(allocator, capacity);
			}
			for (int i = 0; i < array.size; i++) {
				new (get(i)) T(array[i]);
			}
			return *this;
		}
		StaticDynArray<T, LOCAL_SIZE>& operator= (StaticDynArray<T, LOCAL_SIZE>&& array) {
			free();

			data = array.data;
			array.data = nullptr;
			memcpy(localarr, array.localarr, LOCAL_SIZE * sizeof(T));
			size = array.size;
			array.size = 0;
			capacity = array.capacity;
			array.capacity = 0;
			allocator = array.allocator;
			return *this;
		}
		~StaticDynArray() {
			free();
		}

		void shrink() {
			if (size < LOCAL_SIZE) {
				t_free<T>(allocator, data);
				data = nullptr;
				capacity = 0;
			}
			else if (4 > this->capacity) {
				size_t neededcap = LOCAL_SIZE;
				capacity = MAX(capacity, 4);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
		}
		void push_back(T&& ele) {
			size_t neededcap = size + 1;
			if (neededcap > LOCAL_SIZE && capacity < neededcap) {
				neededcap -= LOCAL_SIZE;
				capacity = MAX(capacity, 4);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			new (get(size)) T(std::move(ele));
		}
		T* push_back(T& ele) {
			size_t neededcap = size + 1;
			if (neededcap > LOCAL_SIZE && capacity < neededcap) {
				neededcap -= LOCAL_SIZE;
				capacity = MAX(capacity, 4);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			new (get(size)) T(ele);
			return get(size++);
		}
		void push_back(T&& ele, size_t count) {
			size_t neededcap = size + count;
			if (neededcap > LOCAL_SIZE && capacity < neededcap) {
				neededcap -= LOCAL_SIZE;
				capacity = MAX(capacity, 4);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			for (; size < neededcap; size++) {
				new (get(size)) T(ele);
			}
		}
		void push_back(T& ele, size_t count) {
			size_t neededcap = size + count;
			if (neededcap > LOCAL_SIZE && capacity < neededcap) {
				neededcap -= LOCAL_SIZE;
				capacity = MAX(capacity, 4);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			for (; size < neededcap; size++) {
				new (get(size)) T(ele);
			}
		}
		template< class... Args >
		T* emplace_back(Args&&... args) {
			size_t neededcap = size + 1;
			if (neededcap > LOCAL_SIZE && capacity < neededcap) {
				neededcap -= LOCAL_SIZE;
				capacity = MAX(capacity, 4);
				while (capacity < neededcap) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			new (get(size)) T(std::forward<Args>(args)...);
			return get(size++);
		}
		void pop_back(size_t count = 1) {
			get(--size)->~T();
		}
		T& front() {
			return *get(0);
		}
		T& back() {
			return *get(size - 1);
		}

		void clear() {
			for (size_t i = 0; i < size; i++) {
				get(i)->~T();
			}
			size = 0;
		}
		void resize(size_t size, const T& ele) {
			if (size > LOCAL_SIZE && size > (capacity - LOCAL_SIZE)) {
				capacity = MAX(capacity, 4);
				size_t needed = size - LOCAL_SIZE;
				while (capacity < needed) capacity *= 2;
				data = t_reallocate<T>(allocator, data, capacity);
			}
			for (size_t i = this->size; i < size; i++) {
				new (get(i)) T(ele);
			}
			this->size = size - LOCAL_SIZE;
		}

		T& operator[] (size_t i) {
			return *get(i);
		}
		const T& operator[] (size_t i) const {
			return *get(i);
		}

		struct iterator {
			StaticDynArray<T, LOCAL_SIZE>* arr;
			size_t index = 0;

			iterator(StaticDynArray<T, LOCAL_SIZE>* arr, size_t index) : arr(arr), index(index) {}
			iterator(const iterator& it) : arr(it.arr), index(it.index) {}
			iterator(iterator&& it) : arr(it.arr), index(it.index) {}
			iterator& operator=(iterator&& it) {
				this->arr = it.arr;
				this->index = it.index;
			}
			~iterator() {}


			T& operator[] (size_t i) {
				return *arr->get(index + i);
			}
			const T& operator[] (size_t i) const {
				return *arr->get(index + i);
			}
			T& operator->() {
				return *arr->get(index);
			}
			T& operator*() {
				return *arr->get(index);
			}
			bool operator<(iterator& it) {
				return index < it.index;
			}
			bool operator<=(iterator& it) {
				return index <= it.index;
			}
			bool operator>(iterator& it) {
				return index > it.index;
			}
			bool operator>=(iterator& it) {
				return index >= it.index;
			}
			bool operator==(iterator& it) {
				return index == it.index;
			}
			bool operator!=(iterator& it) {
				return index != it.index;
			}
			iterator operator+(size_t i) {
				return iterator(arr, index + i);
			}
			iterator operator-(size_t i) {
				return iterator(arr, index - i);
			}
			iterator& operator+=(size_t i) {
				index += i;
				return *this;
			}
			iterator& operator-=(size_t i) {
				index -= i;
				return *this;
			}
			T& operator++() {
				return *arr->get(++index);
			}
			T& operator--() {
				return *arr->get(--index);
			}
			T& operator++(int) {
				return *arr->get(index++);
			}
			T& operator--(int) {
				return *arr->get(index--);
			}
		};

		iterator begin() {
			return iterator(this, 0);
		}
		iterator end() {
			return iterator(this, size);
		}
		const iterator begin() const {
			return iterator(this, 0);
		}
		const iterator end() const {
			return iterator(this, size);
		}
	};

	class IdGenerator {
		u32 val = 0;
	public:
		u32 next() {
			return ++val;
		}
		void clear() {
			val = 0;
		}
	};
	template<typename T>
	struct IdArray {
		DynArray<T> list;
		typedef typename DynArray<T>::iterator iterator;


		IdArray() {}
		IdArray(std::initializer_list<T> list) : list(list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i].id = i + 1;
			}
			this->list.insert(list.begin(), list.end(), this->list.begin());
		}
		IdArray(DynArray<T> list) : list(list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i].id = i + 1;
			}
			this->list.insert(list.begin(), list.end(), this->list.begin());
		}
		~IdArray() {

		}

		u32 insert(T&& ele) {
			for (size_t i = 0; i < list.size(); i++) {
				if (!list[i].id) {
					u32 id = i + 1;
					list[i] = std::move(ele);
					list[i].id = id;
					return id;
				}
			}
			u32 id = list.size() + 1;
			list.push_back(std::move(ele));
			list.back().id = id;
			return id;
		}
		u32 insert(const T& ele) {
			for (size_t i = 0; i < list.size(); i++) {
				if (!list[i].id) {
					u32 id = (u32)(i + 1);
					list[i] = ele;
					list[i].id = id;
					return id;
				}
			}
			u32 id = (u32)(list.size() + 1);
			list.push_back(ele);
			list.back().id = id;
			return id;
		}
		auto begin() -> decltype (list.begin()) {
			return list.begin();
		}
		auto end() -> decltype (list.end()) {
			return list.end();
		}
		size_t size() {
			return list.size();
		}
		auto back() -> decltype (list.back()) {
			return list.back();
		}
		iterator erase(iterator it) {
			it->id = 0;
			return ++it;
		}
		void remove(u32 id) {
			T* ptr = get(id);
			if (ptr->id) {
				ptr->~T();
				ptr->id = 0;
			}
		}
		T* get(u32 id) {
			return id && id <= list.size() ? &list[id - 1] : nullptr;
		}
		T& operator[] (u32 id) {
			return *get(id);
		}
		void clear() {
			list.clear();
		}
	};

	inline u32 unpack_id_from_handle(u64 handle) {
		return (u32)(handle >> 32);
	}
	inline u32 unpack_uid_from_handle(u64 handle) {
		return (u32)handle;
	}
	inline u64 pack_handle(u32 id, u32 uid) {
		return (((u64)id) << 32) | (u64)uid;
	}

	template<typename T>
	struct UIdArray {
		IdGenerator m_gen;
		DynArray<T> list;

		typedef typename DynArray<T>::iterator iterator;

		UIdArray() {}
		UIdArray(std::initializer_list<T> init_list) : list(init_list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i]->id = pack_handle(i + 1, m_gen.next());
			}
		}
		UIdArray(DynArray<T>& dynarray) : list(dynarray.list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i]->id = pack_handle(i + 1, m_gen.next());
			}
		}
		~UIdArray() {

		}

		u64 insert(T&& ele) {
			for (size_t i = 0; i < list.size(); i++) {
				if (!list[i].id) {
					ele.id = pack_handle((u32)i + 1, m_gen.next());
					list[i] = ele;
					return ele.id;
				}
			}
			ele.id = pack_handle((u32)list.size() + 1, m_gen.next());
			list.push_back(ele);
			return ele.id;
		}
		u64 insert(const T& ele) {
			for (size_t i = 0; i < list.size(); i++) {
				if (!list[i].id) {
					list[i] = ele;
					list[i].id = pack_handle((u32)i + 1, m_gen.next());
					return list[i].id;
				}
			}
			list.push_back(ele);
			list.back().id = pack_handle((u32)list.size, m_gen.next());
			return list.back().id;
		}
		auto begin() -> decltype (list.begin()) {
			return list.begin();
		}
		auto end() -> decltype (list.end()) {
			return list.end();
		}
		auto size() -> decltype (list.size()) {
			return list.size();
		}
		auto back() -> decltype (list.back()) {
			return list.back();
		}
		iterator erase(iterator it) {
			it->id = 0;
			return ++it;
		}
		T* get(u64 handle) {
			u32 id = unpack_id_from_handle(handle);
			T* ptr = get(id);
			return ptr && ptr->id == handle ? ptr : nullptr;
		}
		T* get(u32 id) {
			return id && id <= list.size() ? &list[id - 1] : nullptr;
		}
		void remove(u64 handle) {
			T* ptr = get(handle);
			if (ptr) {
				ptr->~T();
				ptr->id = 0;
			}
		}
		T& operator[] (u64 handle) {
			return *get(handle);
		}
		void clear() {
			list.clear();
		}
	};

	template<typename T>
	struct IdPtrArray {
		DynArray<T*> list;

		typedef typename DynArray<T*>::iterator iterator;

		IdPtrArray() {}
		IdPtrArray(std::initializer_list<T> list) : list(list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i].id = i + 1;
			}
			this->list.insert(list.begin(), list.end(), this->list.begin());
		}
		IdPtrArray(DynArray<T> list) : list(list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i].id = i + 1;
			}
			this->list.insert(list.begin(), list.end(), this->list.begin());
		}
		~IdPtrArray() {

		}

		T* insert(T* ele) {
			for (size_t i = 0; i < list.size(); i++) {
				if (!list[i]) {
					ele->id = i + 1;
					list[i] = ele;
					return list[i];
				}
			}
			ele->id = list.size() + 1;
			list.push_back(ele);
			return list.back();
		}
		auto begin() -> decltype (list.begin()) {
			return list.begin();
		}
		auto end() -> decltype (list.end()) {
			return list.end();
		}
		auto size() -> decltype (list.size()) {
			return list.size();
		}
		auto back() -> decltype (list.back()) {
			return list.back();
		}
		iterator erase(iterator it) {
			(*it) = nullptr;
			return ++it;
		}
		T* remove(u32 id) {
			T* ptr = get(id);
			list[id - 1] = nullptr;
			return ptr;
		}
		T* get(u32 id) {
			return id && id <= list.size() ? list[id - 1] : nullptr;
		}
		T* operator[] (u32 id) {
			return get(id);
		}
		void clear() {
			list.clear();
		}
	};
	template<typename T>
	struct UIdPtrArray {
		IdGenerator m_gen;
		DynArray<T*> m_list;

		typedef typename DynArray<T*>::iterator iterator;

		UIdPtrArray() {}
		UIdPtrArray(std::initializer_list<T*> list) : m_list(list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i]->id = pack_handle(i + 1, m_gen.next());
			}
			m_list.insert(list.begin(), list.end(), m_list.begin());
		}
		UIdPtrArray(DynArray<T*> list) : m_list(list) {
			for (size_t i = 0; i < list.size(); i++) {
				list[i]->id = pack_handle(i + 1, m_gen.next());
			}
			m_list.insert(list.begin(), list.end(), m_list.begin());
		}
		~UIdPtrArray() {

		}

		T* insert(T* ele) {
			for (size_t i = 0; i < m_list.size(); i++) {
				if (!m_list[i]->id) {
					ele->id = pack_handle(i + 1, m_gen.next());
					m_list[i] = ele;
					return m_list[i];
				}
			}
			ele->id = pack_handle(m_list.size() + 1, m_gen.next());
			m_list.push_back(ele);
			return m_list.back();
		}
		auto begin() -> decltype (m_list.begin()) {
			return m_list.begin();
		}
		auto end() -> decltype (m_list.end()) {
			return m_list.end();
		}
		auto size() -> decltype (m_list.size()) {
			return m_list.size();
		}
		auto back() -> decltype (m_list.back()) {
			return m_list.back();
		}
		iterator erase(iterator it) {
			(*it)->id = 0;
			return ++it;
		}
		T* get(u64 handle) {
			u32 id = unpack_id_from_handle(handle);
			T* ptr = get(id);
			return ptr && ptr->id == handle ? ptr : nullptr;
		}
		T* get(u32 id) {
			return id && id <= m_list.size() ? m_list[id - 1] : nullptr;
		}
		void remove(u64 handle) {
			T* ptr = get(handle);
			if (ptr) ptr->id = 0;
		}
		T* operator[] (u32 id) {
			return get(id);
		}
		void clear() {
			m_list.clear();
		}
	};


	template<typename T>
	struct SparseDynArray {
		struct ElementBlock {
			union {
				T m_element;
				struct {
					u32 m_prev_free;
					u32 m_next_free;
				};
			};
			ElementBlock(u32 prev_free, u32 next_free) {
				m_prev_free = prev_free;
				m_next_free = next_free;
			}
			ElementBlock(const T& element) {
				new (&m_element)T(element);
			}
			ElementBlock(const ElementBlock& element) {
				memcpy(this, &element, sizeof(ElementBlock));
			}
			~ElementBlock() {}

			void replace_ele_by_free(u32 prev_free, u32 next_free) {
				m_element.~T();
				m_prev_free = prev_free;
				m_next_free = next_free;
			}
			std::pair<u32, u32> replace_free_by_ele(const T& element) {
				u32 next_free = m_next_free;
				u32 prev_free = m_prev_free;
				new (&m_element)T(element);
				return std::make_pair(prev_free, next_free);
			}
		};

		DynArray<bool> m_filled_flags;
		DynArray<ElementBlock> m_elements;
		IdGenerator gen;
		u32 m_first_free = 0, m_size = 0;

		void delete_elements() {
			for (size_t i = 0; i < m_elements.size(); i++) {
				if (m_filled_flags[i]) {
					m_elements[i].m_element.~T();
				}
			}
		}

		SparseDynArray() : m_filled_flags(), m_elements() {}
		SparseDynArray(const SparseDynArray& array) = default;
		SparseDynArray(SparseDynArray&& array) = default;
		~SparseDynArray() {
			delete_elements();
		}

		u32 insert(const T& element) {

			u32 free_index = m_first_free;
			if (free_index) {
				// adjust index once
				free_index--;

				assert(!m_filled_flags[free_index]);

				std::pair<u32, u32> free_pair = m_elements[free_index].replace_free_by_ele(element);
				m_first_free = free_pair.second;

				m_filled_flags[free_index] = true;
				++m_size;
				return free_index + 1;
			}
			else {
				m_filled_flags.push_back(true);
				m_elements.emplace_back(element);
				assert(m_filled_flags.size() == m_elements.size());
				++m_size;
				return static_cast<u32>(m_elements.size());
			}
		}
		u32 insert(T&& element) {
			return insert(element);
		}
		
		void remove_trailing() {
			while (!m_filled_flags.back()) {
				u32 prev_free = m_elements.back().m_prev_free;
				u32 next_free = m_elements.back().m_next_free;
				
				if(prev_free) m_elements[prev_free - 1].m_next_free = next_free;
				else m_first_free = next_free;
				
				if(next_free) m_elements[next_free - 1].m_prev_free = prev_free;
				
				m_filled_flags.pop_back();
				m_elements.pop_back();
			}
		}
		void remove(u32 index) {
			if (m_filled_flags[index - 1]) {
				if(m_first_free) m_elements[m_first_free - 1].m_prev_free = index;
				m_elements[index - 1].replace_ele_by_free(0, m_first_free);
				
				m_first_free = index;
				m_filled_flags[index - 1] = false;

				--m_size;
				remove_trailing();
			}
		}
		void remove(u32 index, T* ele) {
			if (m_filled_flags[index - 1]) {
				*ele = m_elements[index - 1].m_ele;
				m_elements[index - 1].replace_ele_by_free(0, m_first_free);
				m_first_free = index;
				m_filled_flags[index - 1] = false;

				--m_size;
				remove_trailing();
			}
		}
		void clear() {
			delete_elements();
			m_filled_flags.clear();
			m_elements.clear();
			m_size = 0;
		}
		bool empty() {
			return size == 0;
		}
		bool empty(u32 index) {
			return !m_filled_flags[index];
		}
		T* get(u32 index) {
			assert(m_filled_flags[index]);
			return &m_elements[index].m_element;
		}
		T& operator[](u32 index) {
			assert(m_filled_flags[index]);
			return m_elements[index].m_element;
		}

		size_t size() {
			return m_size;
		}


		struct iterator {
			typename DynArray<bool>::iterator m_bit;
			typename DynArray<ElementBlock>::iterator m_eit;

			iterator(SparseDynArray<T>* arr) : m_bit(arr->m_filled_flags.begin()), m_eit(arr->m_elements.begin()) {}
			iterator(typename DynArray<bool>::iterator bit, typename DynArray<ElementBlock>::iterator eit) : m_bit(bit), m_eit(eit) {}
			iterator(const iterator& it) = default;
			iterator(iterator&& it) = default;
			iterator& operator=(iterator&& it) = default;
			~iterator() = default;

			T& operator->() {
				return *m_eit;
			}
			std::optional<T*> operator*() {
				if(*m_bit) {
					return std::make_optional<T*>(&m_eit->m_element);
				} else {
					return std::optional<T*>();
				}
			}
			bool operator<(iterator& it) {
				return m_eit < it.m_eit;
			}
			bool operator<=(iterator& it) {
				return m_eit <= it.m_eit;
			}
			bool operator>(iterator& it) {
				return m_eit > it.m_eit;
			}
			bool operator>=(iterator& it) {
				return m_eit >= it.m_eit;
			}
			bool operator==(iterator& it) {
				return m_eit == it.m_eit;
			}
			bool operator!=(iterator& it) {
				return m_eit != it.m_eit;
			}
			operator bool() {
				return *m_bit;
			}
			iterator& operator++() {
				++m_bit;
				++m_eit;
				return *this;
			}
			iterator& operator--() {
				++m_bit;
				++m_eit;
				return *this;
			}
			iterator&& operator++(int) {
				return std::move(++iterator(m_bit, m_eit));
			}
			iterator&& operator--(int) {
				return std::move(--iterator(m_bit, m_eit));
			}
		};

		iterator begin() {
			return iterator(this);
		}
		iterator end() {
			return iterator(this->m_filled_flags.end(), this->m_elements.end());
		}
		const iterator begin() const {
			return iterator(this);
		}
		const iterator end() const {
			return iterator(this->m_filled_flags.end(), this->m_elements.end());
		}
	
		iterator erase(iterator& it) {
			if(*it.m_bit) {
				printf("erase\n");
				*it.m_bit = false;
				it.m_eit->replace_ele_by_free(0, m_first_free);
				--m_size;
				remove_trailing();
			}
			return ++it;
		}
	};

}