<!-- 文件名: LoginPage.vue 描述: 登录页，提交成功后进入主机列表 作者: 江超欢 创建日期: 2026-12-11 -->
<script setup lang="ts">
import { ref } from "vue"
import { useRouter } from "vue-router"

import { api } from "../api/client"

const router = useRouter()
const username = ref("")
const password = ref("")
const loading = ref(false)
const error = ref("")

// submit 提交登录；失败时展示统一提示，避免暴露账号是否存在
async function submit() {
  loading.value = true
  error.value = ""
  try {
    await api.post("/api/login", { username: username.value, password: password.value })
    await router.push("/hosts")
  } catch {
    error.value = "用户名或密码错误"
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login">
    <el-card class="login-card">
      <h2>CoreOps 登录</h2>
      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item label="用户名">
          <el-input v-model="username" autocomplete="username" />
        </el-form-item>
        <el-form-item label="密码">
          <el-input v-model="password" type="password" show-password autocomplete="current-password" />
        </el-form-item>
        <p v-if="error" class="error">{{ error }}</p>
        <el-button type="primary" native-type="submit" :loading="loading" class="submit">登录</el-button>
      </el-form>
    </el-card>
  </div>
</template>

<style scoped>
.login {
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: 100vh;
  background: #f5f7fa;
}
.login-card {
  width: 360px;
}
.submit {
  width: 100%;
}
.error {
  color: var(--el-color-danger);
  margin-bottom: 12px;
}
</style>
